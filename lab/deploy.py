"""Deploy the Automated Internet Firewall through Network Security Manager (API only).

Object model (as discovered, see README):
  rule        one setting. INSPECTION rules hold FirewallPolicyV2 content, one key each:
              PolicyMode | FirewallDefaultAction | StatefulEngineOptions |
              IpsRuleGroupEntry | FirewallRuleGroupEntry
              CONFIGURATION rules hold firewall-resource settings:
              LoggingConfiguration | EnabledAnalysisTypes
  policy      ordered rules + subnet connectivity (default + overrides)
  scope       which VPCs (by tag); override scopes select subnets by tag
  deployment  binds one policy to one scope
"""
import time

from common import LAB, load_state, log, logs, nfw, nsm, save_state, wait_until

st = load_state()
N = st.setdefault("NSM", {})
MODE = "MONITOR"


def rule(name, rtype, cfg):
    if name in N:
        return N[name]
    r = nsm.create_rule(ruleName=name, firewallType="IGW_FIREWALL", ruleType=rtype,
                        configuration=cfg, isPublished=True, tags={"lab": LAB})
    N[name] = r["ruleArn"]
    save_state(st)
    log("rule", name, r["ruleArn"].rsplit(":", 2)[-2:])
    return N[name]


IPS = st["IPS"]
log_cfg = {"LogDestinationConfigs": [
    {"LogType": t, "LogDestinationType": "CloudWatchLogs", "LogDestination": {"logGroup": f"/nfwlab/{t.lower()}"}}
    for t in ("ALERT", "FLOW", "TLS")]}

ORDER = [
    ("lab-mode", "INSPECTION", {"PolicyMode": MODE}),
    ("lab-default-drop", "INSPECTION", {"FirewallDefaultAction": "DROP"}),
    ("lab-stream-reject", "INSPECTION", {"StatefulEngineOptions": {"StreamExceptionPolicy": "REJECT"}}),
    ("lab-alert-domains", "INSPECTION", {"IpsRuleGroupEntry": {"ResourceArn": IPS["alert-domains"]}}),
    ("lab-allow-domains", "INSPECTION", {"IpsRuleGroupEntry": {"ResourceArn": IPS["allow-domains"]}}),
    ("lab-allow-scoped-b", "INSPECTION", {"IpsRuleGroupEntry": {"ResourceArn": IPS["allow-scoped-b"]}}),
    ("lab-ports", "INSPECTION", {"IpsRuleGroupEntry": {"ResourceArn": IPS["ports"]}}),
    ("lab-logging", "CONFIGURATION", {"LoggingConfiguration": log_cfg}),
]
rule_arns = [rule(*x) for x in ORDER]

try:
    rule_arns.append(rule("lab-analysis", "CONFIGURATION", {"EnabledAnalysisTypes": ["TLS_SNI", "HTTP_HOST"]}))
except Exception as e:
    st["ANALYSIS_RULE_ERROR"] = str(e)
    save_state(st)
    log("analysis rule refused:", e)


def scope(name, cfg, special=None):
    if name in N:
        return N[name]
    kw = dict(scopeName=name, scopeConfiguration=cfg, isPublished=True, tags={"lab": LAB})
    if special:
        kw["specializedScopeType"] = special
    r = nsm.create_scope(**kw)
    N[name] = r["scopeArn"]
    save_state(st)
    log("scope", name)
    return N[name]


def by_tag(rtype, k, v):
    return {"resourceScopes": {rtype: {"include": {"expression": {"criteria": {"tags": {k: v}}}}}}}


S_VPC = scope("lab-vpcs", by_tag("AWS::EC2::VPC", "fw-scope", "lab"))
S_PUB = scope("lab-public-subnets", by_tag("AWS::EC2::Subnet", "subnet-role", "public"),
              "IGW_FIREWALL_SUBNET_CONNECTIVITY_OVERRIDE")
S_ISO = scope("lab-isolated-subnets", by_tag("AWS::EC2::Subnet", "subnet-role", "isolated"),
              "IGW_FIREWALL_SUBNET_CONNECTIVITY_OVERRIDE")

if "lab-egress" not in N:
    r = nsm.create_policy(
        policyName="lab-egress", priority=10, firewallType="IGW_FIREWALL", isPublished=True,
        associatedTemplateAndRuleList=[{"ruleIdentifier": a} for a in rule_arns],
        policyConfiguration={
            "remediationEnabled": True, "resourcesCleanUp": True,
            "igwFirewallConfig": {
                "defaultSubnetConnectivity": "outbound-only",
                "subnetConnectivityOverrides": [
                    {"connectivityType": "bidirectional", "scopes": [S_PUB]},
                    {"connectivityType": "exclude", "scopes": [S_ISO]}]}},
        tags={"lab": LAB})
    N["lab-egress"] = r["policyArn"]
    save_state(st)
    log("policy lab-egress")

if "lab-deploy" not in N:
    r = nsm.create_deployment(
        deploymentName="lab-deploy", deploymentConfiguration={"enableCrossAccountVisibility": False},
        associatedPolicyList=[{"policyIdentifier": N["lab-egress"]}],
        associatedScopeList=[{"scopeIdentifier": S_VPC}], isPublished=True, tags={"lab": LAB})
    N["lab-deploy"] = r["deploymentArn"]
    st["T_DEPLOY"] = time.time()
    save_state(st)
    log("deployment lab-deploy created")

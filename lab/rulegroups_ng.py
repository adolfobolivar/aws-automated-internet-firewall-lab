"""Next-gen (FIREWALL engine) versions of the groups that classic Suricata alert/pass
syntax could not express, plus test S1: which rule-group types NSM accepts."""
import json
from common import load_state, save_state, nfw, nsm, log

st = load_state(); RG = st["RG"]
HOME = {"IPSets": {"HOME_NET": {"Definition": ["10.0.0.0/8"]}}}


def fr(proto, hook, ports, sid, msg):
    return {"Action": "ACCEPT", "ActionScope": "FLOW", "Hook": hook, "Protocol": proto,
            "SourceIPs": "$HOME_NET", "DestIPs": "any", "SourcePorts": "any", "DestPorts": ports,
            "RuleOptions": [{"Keyword": "sid", "Settings": [str(sid)]}, {"Keyword": "msg", "Settings": [f'"{msg}"']}],
            "AlertEnabled": True, "AcceptPriorHooks": True}


NG = {
    "ports": {"FirewallRules": [fr("SSH", "SSH_REQUEST_BANNER_DONE", "any", 101, "lab ssh"),
                                fr("UDP", "UDP_FLOW_START", "123", 103, "lab ntp")]},
    "https-all": {"FirewallRules": [fr("TLS", "TLS_CLIENT_HELLO", "443", 201, "lab allow https")]},
    "suricata-https": {"RulesString": 'accept:hook tls:client_hello $HOME_NET any -> any 443 (msg:"lab allow https (suricata)"; alert; sid:211; rev:1;)\n'},
}
for name, src in NG.items():
    k = f"fw:{name}"
    if not str(RG.get(k, "")).startswith("arn:"):
        try:
            RG[k] = nfw.create_rule_group(RuleGroupName=f"lab2-{name}", Type="FIREWALL", Capacity=20,
                                          FirewallRuleGroup={"RulesSource": src, "RuleVariables": HOME}
                                          )["RuleGroupResponse"]["RuleGroupArn"]
        except Exception as e:
            RG[k] = "ERROR: " + str(e)[:500]
    log(k, RG[k][:200])
save_state(st)

# S1: does an IGW_FIREWALL inspection rule accept each kind of rule group?
s1 = {}
for k, arn in RG.items():
    if not str(arn).startswith("arn:"):
        continue
    try:
        r = nsm.create_rule(ruleName="s1-probe", firewallType="IGW_FIREWALL", ruleType="INSPECTION", isPublished=False,
                            configuration={"FirewallRuleGroupEntries": [{"Priority": 10, "ResourceArn": arn}]})
        s1[k] = "ACCEPTED"
        nsm.delete_rule(ruleIdentifier=r["ruleId"])
    except Exception as e:
        s1[k] = "REFUSED: " + str(e).split(": ", 1)[-1][:300]
    log("S1", k, s1[k])
st["S1"] = s1
save_state(st)

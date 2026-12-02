"""R12 workaround: source-scoped allowlist written as FirewallRules with an explicit
SourceIPs CIDR, instead of a domain list + group-level HOME_NET (which was ignored)."""
import time
from common import load_state, log, nfw, nsm, run, save_raw, save_state

st = load_state()
if "fw:scoped-b-explicit" not in st["RG"]:
    def r(proto, hook, buf, sid):
        return {"Action": "ACCEPT", "ActionScope": "FLOW", "Hook": hook, "Protocol": proto,
                "SourceIPs": "10.20.0.0/16", "DestIPs": "any", "SourcePorts": "any", "DestPorts": "any",
                "RuleOptions": [{"Keyword": buf}, {"Keyword": "content", "Settings": ['"wikipedia.org"']},
                                {"Keyword": "endswith"}, {"Keyword": "sid", "Settings": [str(sid)]},
                                {"Keyword": "msg", "Settings": ['"lab-b only wikipedia"']}],
                "AlertEnabled": True, "AcceptPriorHooks": True}
    st["RG"]["fw:scoped-b-explicit"] = nfw.create_rule_group(
        RuleGroupName="lab2-scoped-b-explicit", Type="FIREWALL", Capacity=20,
        FirewallRuleGroup={"RulesSource": {"FirewallRules": [r("TLS", "TLS_CLIENT_HELLO", "tls.sni", 3101)]}}
    )["RuleGroupResponse"]["RuleGroupArn"]
    save_state(st)
arn = st["NSM"]["lab-fw-allow-scoped-b"]
g = nsm.get_rule(ruleIdentifier=arn)
nsm.update_rule(ruleIdentifier=arn, updateToken=g["updateToken"], isPublished=True,
                configuration={"FirewallRuleGroupEntry": {"Priority": 20, "ResourceArn": st["RG"]["fw:scoped-b-explicit"]}})
log("NSM rule lab-fw-allow-scoped-b now references lab2-scoped-b-explicit; waiting 120 s")
time.sleep(120)
out = "lab-b-private-1:\n" + run(st["B_I_PRIV1"], "h https://en.wikipedia.org") + \
      "\nlab-a-private-1:\n" + run(st["A_I_PRIV1"], "h https://en.wikipedia.org; h https://www.wikipedia.org")
log(out)
save_raw("enforce/R12-workaround.txt", out)

"""M2 (policy tamper) + M3/M4 via direct rule-group edit."""
import json, time
from common import load_state, log, nfw, run, save_raw
st = load_state(); out = {}
f = nfw.describe_firewall(FirewallName=st["A_VPC"], FirewallType="IGW_FIREWALL")
pol = f["Firewall"]["FirewallPolicyArn"]
p = nfw.describe_firewall_policy_v2(FirewallPolicyV2Arn=pol)
try:
    nfw.update_firewall_policy_v2(FirewallPolicyV2Arn=pol, UpdateToken=p["UpdateToken"],
                                  FirewallPolicyV2={**p["FirewallPolicyV2"], "FirewallDefaultAction": "ACCEPT"})
    out["M2 update_firewall_policy_v2(DefaultAction=ACCEPT)"] = "ALLOWED (!)"
except Exception as e:
    out["M2 update_firewall_policy_v2(DefaultAction=ACCEPT)"] = str(e)

arn = st["RG"]["fw:allow-domains"]
LOOP = ("t0=$(date +%s); while [ \"$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 https://www.iana.org)\" OP 000 ]; do "
        "[ $(($(date +%s)-t0)) -gt 900 ] && echo timeout && break; sleep 5; done; echo flipped_after=$(($(date +%s)-t0))s")


def set_targets(targets):
    g = nfw.describe_rule_group(RuleGroupArn=arn, Type="FIREWALL")
    body = g["FirewallRuleGroup"]
    body["RulesSource"]["RulesSourceList"]["Targets"] = targets
    nfw.update_rule_group(RuleGroupArn=arn, Type="FIREWALL", UpdateToken=g["UpdateToken"], FirewallRuleGroup=body)


base = ["example.com", ".github.com", "checkip.amazonaws.com", "httpbin.org"]
try:
    set_targets(base + ["www.iana.org"])
    out["M3 update_rule_group (add www.iana.org)"] = "accepted"
    out["M3 instance loop"] = run(st["A_I_PRIV1"], LOOP.replace("OP", "="), timeout=1000)
    set_targets(base)
    out["M4 revert (remove www.iana.org)"] = "accepted"
    out["M4 instance loop"] = run(st["A_I_PRIV1"], LOOP.replace("OP", "!="), timeout=1000)
except Exception as e:
    out["M3/M4 error"] = str(e)
save_raw("enforce/M2b-M3-M4.txt", json.dumps(out, indent=1))
log(json.dumps(out, indent=1))

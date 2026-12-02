"""Create the lab rule groups (runbook section 4).

Each logical group is created twice when possible:
  - classic  : Type=STATEFUL (what an existing centralized firewall uses today)
  - next-gen : Type=FIREWALL (the "Next Generation" engine used by FirewallPolicyV2)
so test S1 can record which kinds NSM accepts for the Automated Internet Firewall.
"""
import json

from common import log, load_state, nfw, save_state

st = load_state()
DOMAINS = ["example.com", ".github.com", "checkip.amazonaws.com", "httpbin.org"]
TT = ["TLS_SNI", "HTTP_HOST"]


def rsl(targets, kind):
    return {"RulesSourceList": {"Targets": targets, "TargetTypes": TT, "GeneratedRulesType": kind}}


SURICATA_PORTS = """alert ssh $HOME_NET any -> $EXTERNAL_NET any (msg:"lab ssh alert"; sid:101; rev:1;)
pass ssh $HOME_NET any -> $EXTERNAL_NET any (msg:"lab ssh pass"; sid:102; rev:1;)
alert udp $HOME_NET any -> $EXTERNAL_NET 123 (msg:"lab ntp alert"; sid:103; rev:1;)
pass udp $HOME_NET any -> $EXTERNAL_NET 123 (msg:"lab ntp pass"; sid:104; rev:1;)
"""
SURICATA_HTTPS = """alert tls any any -> any any (msg:"lab log tls"; sid:202; rev:1;)
alert http any any -> any any (msg:"lab log http"; sid:203; rev:1;)
pass tls $HOME_NET any -> any 443 (msg:"lab allow https"; sid:201; rev:1;)
"""

GROUPS = {
    # name: (capacity, rules-source, HOME_NET or None)
    "alert-domains": (100, rsl(DOMAINS, "ALERTLIST"), ["10.0.0.0/8"]),
    "allow-domains": (100, rsl(DOMAINS, "ALLOWLIST"), ["10.0.0.0/8"]),
    "allow-scoped-b": (50, rsl([".wikipedia.org"], "ALLOWLIST"), ["10.20.0.0/16"]),
    "ports": (50, {"RulesString": SURICATA_PORTS}, ["10.0.0.0/8"]),
    "suricata-https": (50, {"RulesString": SURICATA_HTTPS}, ["10.0.0.0/8"]),
    "big-list": (3000, rsl([f"d{i}.lab-test-domain.net" for i in range(1000)], "ALLOWLIST"), ["10.0.0.0/8"]),
}

results = st.setdefault("RG", {})
for name, (cap, src, home) in GROUPS.items():
    body = {"RulesSource": src}
    if home:
        body["RuleVariables"] = {"IPSets": {"HOME_NET": {"Definition": home}}}
    # classic
    key = f"classic:{name}"
    if key not in results:
        try:
            r = nfw.create_rule_group(
                RuleGroupName=f"lab-{name}", Type="STATEFUL", Capacity=cap,
                RuleGroup={**body, "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"}})
            results[key] = r["RuleGroupResponse"]["RuleGroupArn"]
        except Exception as e:
            results[key] = "ERROR: " + str(e)
    # next-gen FIREWALL engine
    key = f"fw:{name}"
    if key not in results:
        try:
            r = nfw.create_rule_group(RuleGroupName=f"lab2-{name}", Type="FIREWALL",
                                      Capacity=cap, FirewallRuleGroup=body)
            results[key] = r["RuleGroupResponse"]["RuleGroupArn"]
        except Exception as e:
            results[key] = "ERROR: " + str(e)
    save_state(st)

# R3: duplicate apex + wildcard entry
if "dup-test" not in results:
    for typ, kw in (("STATEFUL", {"RuleGroup": {"RulesSource": {"RulesSourceList": {
            "Targets": ["github.com", ".github.com"], "TargetTypes": ["TLS_SNI"], "GeneratedRulesType": "ALLOWLIST"}}}}),
                    ("FIREWALL", {"FirewallRuleGroup": {"RulesSource": {"RulesSourceList": {
            "Targets": ["github.com", ".github.com"], "TargetTypes": ["TLS_SNI"], "GeneratedRulesType": "ALLOWLIST"}}}})):
        try:
            r = nfw.create_rule_group(RuleGroupName=f"lab-dup-test-{typ.lower()}", Type=typ, Capacity=10, DryRun=True, **kw)
            results[f"dup-test:{typ}"] = "ACCEPTED (dry run)"
        except Exception as e:
            results[f"dup-test:{typ}"] = "REJECTED: " + str(e)
    results["dup-test"] = True
    save_state(st)

for k, v in results.items():
    log(k, "->", v if isinstance(v, str) and v.startswith(("ERROR", "REJ", "ACC")) else ("ok" if v else v))

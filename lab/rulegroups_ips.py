"""IPS-type rule groups for the Automated Internet Firewall.

Finding (S1): an IGW_FIREWALL inspection rule only accepts `IpsRuleGroupEntries`.
Classic STATEFUL groups are refused ("incorrect entity type") and FIREWALL-engine
groups use a key NSM does not recognise. IPS groups only take Suricata strings,
so the domain lists are converted to Suricata rules, the same way classic
Network Firewall generates them from a domain list.
"""
from common import load_state, log, nfw, nsm, save_state

st = load_state()
RG = st.setdefault("IPS", {})
DOMAINS = ["example.com", ".github.com", "checkip.amazonaws.com", "httpbin.org"]


def domain_rules(domains, action, sid0, msg):
    """Suricata rules equivalent to a classic domain list (TLS_SNI + HTTP_HOST)."""
    out, sid = [], sid0
    for d in domains:
        if d.startswith("."):
            m = f'content:"{d}"; nocase; endswith;'           # subdomains only (classic semantics)
        else:
            m = f'content:"{d}"; nocase; startswith; endswith;'
        out.append(f'{action} tls $HOME_NET any -> $EXTERNAL_NET any (tls.sni; {m} '
                   f'msg:"{msg} tls {d}"; flow:to_server,established; sid:{sid}; rev:1;)')
        mh = m.replace(" nocase;", "")  # http.host is already lower-cased; nocase is rejected
        out.append(f'{action} http $HOME_NET any -> $EXTERNAL_NET any (http.host; {mh} '
                   f'msg:"{msg} http {d}"; flow:to_server,established; sid:{sid + 1}; rev:1;)')
        sid += 2
    return "\n".join(out) + "\n"


GROUPS = {
    "alert-domains": (domain_rules(DOMAINS, "alert", 1000, "allowlisted"), ["10.0.0.0/8"], 100),
    "allow-domains": (domain_rules(DOMAINS, "pass", 2000, "allowlisted"), ["10.0.0.0/8"], 100),
    "allow-scoped-b": (domain_rules([".wikipedia.org"], "pass", 3000, "lab-b only"), ["10.20.0.0/16"], 50),
    "ports": ("""alert ssh $HOME_NET any -> $EXTERNAL_NET any (msg:"lab ssh alert"; sid:101; rev:1;)
pass ssh $HOME_NET any -> $EXTERNAL_NET any (msg:"lab ssh pass"; sid:102; rev:1;)
alert udp $HOME_NET any -> $EXTERNAL_NET 123 (msg:"lab ntp alert"; sid:103; rev:1;)
pass udp $HOME_NET any -> $EXTERNAL_NET 123 (msg:"lab ntp pass"; sid:104; rev:1;)
""", ["10.0.0.0/8"], 50),
    "https-all": ("""alert tls any any -> any any (msg:"lab log tls"; sid:202; rev:1;)
alert http any any -> any any (msg:"lab log http"; sid:203; rev:1;)
pass tls $HOME_NET any -> any 443 (msg:"lab allow https"; sid:201; rev:1;)
""", ["10.0.0.0/8"], 50),
    "big-list": (domain_rules([f"d{i}.lab-test-domain.net" for i in range(1000)], "pass", 10000, "big"),
                 ["10.0.0.0/8"], 3000),
}

for name, (rules, home, cap) in GROUPS.items():
    if str(RG.get(name, "")).startswith("arn:"):
        continue
    try:
        RG[name] = nfw.create_rule_group(
            RuleGroupName=f"lab-ips-{name}", Type="IPS", Capacity=cap,
            IpsRuleGroup={"RulesSource": {"RulesString": rules},
                          "RuleVariables": {"IPSets": {"HOME_NET": {"Definition": home}}}},
        )["RuleGroupResponse"]["RuleGroupArn"]
    except Exception as e:
        RG[name] = "ERROR: " + str(e)[:600]
    log(name, RG[name][:300])
    save_state(st)

# S1 again, now with IpsRuleGroupEntries
s1 = st.setdefault("S1_IPS", {})
for name, arn in RG.items():
    if not arn.startswith("arn:") or name in s1:
        continue
    try:
        r = nsm.create_rule(ruleName=f"s1-{name}", firewallType="IGW_FIREWALL", ruleType="INSPECTION",
                            isPublished=False,
                            configuration={"IpsRuleGroupEntry": {"ResourceArn": arn}})
        s1[name] = "ACCEPTED"
        nsm.delete_rule(ruleIdentifier=r["ruleArn"])
    except Exception as e:
        s1[name] = "REFUSED: " + str(e).split(": ", 1)[-1][:300]
    log("S1", name, s1[name])
save_state(st)

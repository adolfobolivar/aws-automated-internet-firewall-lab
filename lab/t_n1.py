"""N1 - baseline before the firewall exists: private subnets have no internet, public does."""
from common import load_state, log, run, save_raw, ssm, wait_until

st = load_state()
ids = [st[k] for k in ("A_I_PRIV1", "A_I_PRIV2", "A_I_PUB1", "A_I_ISO1", "B_I_PRIV1")]


def online():
    r = ssm.describe_instance_information(Filters=[{"Key": "InstanceIds", "Values": ids}])
    return len([i for i in r["InstanceInformationList"] if i["PingStatus"] == "Online"]) == len(ids)


wait_until(online, timeout=900, desc="SSM agents online")
out = []
for k in ("A_I_PRIV1", "A_I_PUB1", "B_I_PRIV1"):
    o = run(st[k], f"h https://example.com; h -k https://{st['T_IP']}/")
    out.append(f"## {k}\n{o}")
    log(k, o.replace("\n", " | "))
save_raw("N1.txt", "\n".join(out))

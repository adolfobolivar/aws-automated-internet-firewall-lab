"""N8 - coexistence with an existing NAT gateway (migration path).

1. NAT gateway in lab-b public-1 (subnet-role=public -> bidirectional override).
2. lab-b private-1 routes 0.0.0.0/0 to the NAT gateway instead of the IGW.
3. Test with the policy default connectivity = outbound-only, then = flexible.
Records: is the traffic still inspected (unlisted domain blocked, allowed one passes),
which public IP the internet sees, which source IP the firewall logs show.
"""
import sys
import time

from common import ec2, load_state, log, lq, nsm, run, save_raw, save_state, tags, wait_until

st = load_state()
N = st["NSM"]

if "NGW" not in st:
    eip = ec2.allocate_address(Domain="vpc", TagSpecifications=tags("elastic-ip", "lab-b-natgw"))
    ngw = ec2.create_nat_gateway(SubnetId=st["B_PUB1"], AllocationId=eip["AllocationId"],
                                 TagSpecifications=tags("natgateway", "lab-b-natgw"))["NatGateway"]["NatGatewayId"]
    st.update(NGW=ngw, NGW_EIP=eip["AllocationId"], NGW_PUBLIC_IP=eip["PublicIp"])
    save_state(st)
    ec2.get_waiter("nat_gateway_available").wait(NatGatewayIds=[ngw])
    d = ec2.describe_nat_gateways(NatGatewayIds=[ngw])["NatGateways"][0]
    st["NGW_PRIVATE_IP"] = d["NatGatewayAddresses"][0]["PrivateIp"]
    rtn = ec2.create_route_table(VpcId=st["B_VPC"], TagSpecifications=tags("route-table", "lab-b-rt-natgw"))["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rtn, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=ngw)
    old = ec2.describe_route_tables(Filters=[{"Name": "association.subnet-id", "Values": [st["B_PRIV1"]]}])["RouteTables"][0]
    assoc = next(a["RouteTableAssociationId"] for a in old["Associations"] if a.get("SubnetId") == st["B_PRIV1"])
    ec2.replace_route_table_association(AssociationId=assoc, RouteTableId=rtn)
    st["RTN"] = rtn
    save_state(st)
    log("NAT gateway ready", ngw, "private ip", st["NGW_PRIVATE_IP"])
    time.sleep(20)


def probe(label):
    t0 = int(time.time() * 1000)
    out = run(st["B_I_PRIV1"], "h https://example.com; h https://www.iana.org; "
                                "echo public_ip=$(curl -s --max-time 8 https://checkip.amazonaws.com || echo 000)")
    log(label, out.replace("\n", " | "))
    time.sleep(150)  # log delivery
    rows = lq("/nfwlab/alert", f"filter @timestamp >= {t0} and firewall_name = '{st['B_VPC']}' "
              "| stats count(*) as n by event.src_ip, event.tls.sni, event.alert.action", 900)
    return f"### {label}\n{out}\nNAT gateway public IP: {st['NGW_PUBLIC_IP']}  private IP: {st['NGW_PRIVATE_IP']}\n" \
           f"lab-b-private-1 IP: {st['B_I_PRIV1_IP']}\nalert log (lab-b firewall):\n" + \
           "\n".join(str(r) for r in rows)


def set_default(conn):
    p = nsm.get_policy(policyIdentifier=N["lab-egress"])
    cfg = p["policyConfiguration"]
    cfg["igwFirewallConfig"]["defaultSubnetConnectivity"] = conn
    nsm.update_policy(policyIdentifier=N["lab-egress"], updateToken=p["updateToken"],
                      policyConfiguration=cfg, isPublished=True)
    log("default connectivity ->", conn, "; waiting 180 s")
    time.sleep(180)


parts = [probe("default=outbound-only")]
set_default("flexible")
parts.append(probe("default=flexible"))
set_default("outbound-only")
save_raw("enforce/N8.txt", "\n\n".join(parts))

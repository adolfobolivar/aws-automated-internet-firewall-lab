"""Delete every lab resource, using IDs recorded in raw-output/state.json.

Order: NSM deployment -> policy -> scopes -> rules (AWS then removes the IGW
firewalls and releases their NAT EIPs), then ECS, NAT gateway, instances,
endpoints, flow logs, VPCs (subnets before route tables, after endpoints finish
deleting), rule groups, container association, log groups, alarms, S3, IAM.
Only resources created by this lab are touched. Safe to re-run.
"""
import time

from common import (LAB, client, cw, ec2, ecs, iam, load_state, log, logs, nfw,
                    nsm, save_state)

st = load_state()
N = st.get("NSM", {})
s3 = client("s3")


def tryit(desc, fn):
    try:
        fn()
        log("deleted", desc)
    except Exception as e:
        msg = str(e)
        if any(x in msg for x in ("NotFound", "not found", "does not exist", "NoSuch", "InvalidGroup.NotFound")):
            log("already gone", desc)
        else:
            log("FAILED", desc, msg[:200])


# ---- NSM (in dependency order)
tryit("NSM deployment", lambda: nsm.delete_deployment(deploymentIdentifier=N["lab-deploy"]))
time.sleep(10)
tryit("NSM policy", lambda: nsm.delete_policy(policyIdentifier=N["lab-egress"]))
time.sleep(5)
for k in ("lab-vpcs", "lab-public-subnets", "lab-isolated-subnets"):
    if k in N:
        tryit(f"NSM scope {k}", lambda k=k: nsm.delete_scope(scopeIdentifier=N[k]))
for k, arn in N.items():
    if ":rule:" in arn:
        tryit(f"NSM rule {k}", lambda arn=arn: nsm.delete_rule(ruleIdentifier=arn))

# ---- wait for IGW firewalls to disappear, record EIP lifecycle (E1)
lab_vpcs = [st["A_VPC"], st["B_VPC"]]
for _ in range(90):
    fws = [f for f in nfw.list_firewalls(FirewallType="IGW_FIREWALL").get("Firewalls", []) if f["FirewallName"] in lab_vpcs]
    if not fws:
        break
    time.sleep(20)
log("IGW firewalls remaining:", len(fws))
eips = [a for a in ec2.describe_addresses()["Addresses"] if a.get("ServiceManaged") == "igw-firewall"]
log("service-managed igw-firewall EIPs remaining:", len(eips))
st["E1_EIPS_AFTER_DELETE"] = len(eips)
save_state(st)

# ---- ECS
if "ECS_CLUSTER" in st:
    for t in ecs.list_tasks(cluster=st["ECS_CLUSTER"])["taskArns"]:
        ecs.stop_task(cluster=st["ECS_CLUSTER"], task=t, reason="teardown")
    tryit("ECS task definition", lambda: ecs.deregister_task_definition(taskDefinition=st["ECS_TASKDEF"]))

# ---- NAT gateway
if "NGW" in st:
    tryit("NAT gateway", lambda: ec2.delete_nat_gateway(NatGatewayId=st["NGW"]))
    try:
        ec2.get_waiter("nat_gateway_deleted").wait(NatGatewayIds=[st["NGW"]])
    except Exception:
        pass
    tryit("NAT gateway EIP", lambda: ec2.release_address(AllocationId=st["NGW_EIP"]))

# ---- instances
ids = [st[k] for k in ("A_I_PRIV1", "A_I_PRIV2", "A_I_PUB1", "A_I_ISO1", "B_I_PRIV1", "T_I", "A_I_ECS") if k in st]
tryit("instances", lambda: ec2.terminate_instances(InstanceIds=ids))
ec2.get_waiter("instance_terminated").wait(InstanceIds=ids)
if "ECS_CLUSTER" in st:
    tryit("ECS cluster", lambda: ecs.delete_cluster(cluster=st["ECS_CLUSTER"]))

# ---- endpoints, flow logs
vpcs = [st[k] for k in ("A_VPC", "B_VPC", "T_VPC") if k in st]
for v in vpcs:
    eps = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [v]}])["VpcEndpoints"]]
    if eps:
        tryit(f"endpoints in {v}", lambda eps=eps: ec2.delete_vpc_endpoints(VpcEndpointIds=eps))
if "FLOWLOGS" in st:
    tryit("VPC flow logs", lambda: ec2.delete_flow_logs(FlowLogIds=st["FLOWLOGS"]))
log("waiting 120 s for endpoint ENIs to release")
time.sleep(120)

# ---- VPCs
for v in vpcs:
    for _ in range(30):  # interface endpoints can stay "deleting" for several minutes
        eps = [e for e in ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [v]}])["VpcEndpoints"]
               if e["State"].lower() != "deleted"]
        if not eps:
            break
        time.sleep(20)
    for attempt in range(10):
        try:
            for eni in ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [v]}])["NetworkInterfaces"]:
                if eni["Status"] == "available":
                    ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
            for sn in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [v]}])["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            for rt in ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [v]}])["RouteTables"]:
                if not any(a.get("Main") for a in rt["Associations"]):
                    ec2.delete_route_table(RouteTableId=rt["RouteTableId"])
            for sg in ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [v]}])["SecurityGroups"]:
                if sg["GroupName"] != "default":
                    ec2.delete_security_group(GroupId=sg["GroupId"])
            for igw in ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [v]}])["InternetGateways"]:
                ec2.detach_internet_gateway(InternetGatewayId=igw["InternetGatewayId"], VpcId=v)
                ec2.delete_internet_gateway(InternetGatewayId=igw["InternetGatewayId"])
            ec2.delete_vpc(VpcId=v)
            log("deleted VPC", v)
            break
        except Exception as e:
            if "NotFound" in str(e):
                log("already gone VPC", v)
                break
            log("retry VPC", v, str(e)[:150])
            time.sleep(30)

# ---- rule groups
for k, arn in list(st.get("RG", {}).items()) + list(st.get("IPS", {}).items()):
    if isinstance(arn, str) and arn.startswith("arn:"):
        typ = "STATEFUL" if ":stateful-rulegroup/" in arn else "FIREWALL" if ":firewall-rulegroup/" in arn else "IPS"
        tryit(f"rule group {k}", lambda arn=arn, typ=typ: nfw.delete_rule_group(RuleGroupArn=arn, Type=typ))

# container association: only after the IPS rule group that references it is gone
if "CONTAINER_ASSOC" in st:
    tryit("container association", lambda: nfw.delete_container_association(ContainerAssociationArn=st["CONTAINER_ASSOC"]))

# ---- logs, alarms, bucket
for g in ("/nfwlab/alert", "/nfwlab/flow", "/nfwlab/tls", "/nfwlab/vpcflow", "/nfwlab/ecs"):
    tryit(f"log group {g}", lambda g=g: logs.delete_log_group(logGroupName=g))
tryit("alarms", lambda: cw.delete_alarms(AlarmNames=["nfwlab-dropped-lab-a", "nfwlab-dropped-fleet"]))
if "BUCKET" in st:
    def empty_and_delete():
        b = st["BUCKET"]
        while True:
            objs = s3.list_objects_v2(Bucket=b).get("Contents", [])
            if not objs:
                break
            s3.delete_objects(Bucket=b, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
        s3.delete_bucket(Bucket=b)
    tryit("S3 bucket", empty_and_delete)

# ---- IAM
def del_role(name):
    for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
    for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=p)
    iam.delete_role(RoleName=name)


def del_profile():
    iam.remove_role_from_instance_profile(InstanceProfileName=f"{LAB}-ec2", RoleName=f"{LAB}-ec2")
    iam.delete_instance_profile(InstanceProfileName=f"{LAB}-ec2")


tryit("instance profile", del_profile)
for r in (f"{LAB}-ec2", f"{LAB}-flowlogs", f"{LAB}-ecs-exec"):
    tryit(f"IAM role {r}", lambda r=r: del_role(r))
log("teardown finished")

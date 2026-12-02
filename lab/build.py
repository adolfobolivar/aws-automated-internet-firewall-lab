"""Build the lab network, test clients (EC2 + ECS) and log destinations.

Layout (follows the runbook):
  lab-a      10.10.0.0/16  fw-scope=lab   private-1, private-2, public-1, isolated-1 + ECS cluster
  lab-b      10.20.0.0/16  fw-scope=lab   private-1, public-1 (NAT gateway test)
  lab-target 10.99.0.0/16  fw-scope=none  target server with a public IP (outside the firewall)

Private subnets route 0.0.0.0/0 straight to the internet gateway. Without the
firewall's built-in NAT they have no internet access (test N1).
"""
import json
import time

from common import (LAB, REGION, client, ec2, ecs, iam, log, logs, load_state,
                    save_state, tags)

ssmc = client("ssm")
st = load_state()

AZS = [z["ZoneName"] for z in ec2.describe_availability_zones(
    Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]][:2]
AMI = ssmc.get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")["Parameter"]["Value"]
ECS_AMI = ssmc.get_parameter(Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id")["Parameter"]["Value"]
st.update(AZ1=AZS[0], AZ2=AZS[1], AMI=AMI, ECS_AMI=ECS_AMI)


# ---------------------------------------------------------------- IAM
def role(name, service, managed=(), inline=None):
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    try:
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                        Tags=[{"Key": "lab", "Value": LAB}])
    except iam.exceptions.EntityAlreadyExistsException:
        pass
    for p in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=p)
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(inline))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


if "EC2_ROLE" not in st:
    st["EC2_ROLE"] = role(f"{LAB}-ec2", "ec2.amazonaws.com", [
        "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
        "arn:aws:iam::aws:policy/service-role/AmazonEC2ContainerServiceforEC2Role"])
    try:
        iam.create_instance_profile(InstanceProfileName=f"{LAB}-ec2")
        iam.add_role_to_instance_profile(InstanceProfileName=f"{LAB}-ec2", RoleName=f"{LAB}-ec2")
    except iam.exceptions.EntityAlreadyExistsException:
        pass
    st["FL_ROLE"] = role(f"{LAB}-flowlogs", "vpc-flow-logs.amazonaws.com", inline={
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [
            "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups",
            "logs:DescribeLogStreams"], "Resource": "*"}]})
    st["TASK_EXEC_ROLE"] = role(f"{LAB}-ecs-exec", "ecs-tasks.amazonaws.com", [
        "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"])
    save_state(st)
    log("IAM roles created; waiting for propagation")
    time.sleep(20)


# ---------------------------------------------------------------- VPCs
def subnet(vpc, cidr, name, role_tag, az, rt):
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=tags("subnet", name, {"subnet-role": role_tag}))["Subnet"]["SubnetId"]
    ec2.associate_route_table(RouteTableId=rt, SubnetId=sid)
    return sid


def mkvpc(p, name, n, scope, extra_endpoints=()):
    if f"{p}_VPC" in st:
        return
    vpc = ec2.create_vpc(CidrBlock=f"{n}.0.0/16",
                         TagSpecifications=tags("vpc", name, {"fw-scope": scope}))["Vpc"]["VpcId"]
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc])
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    igw = ec2.create_internet_gateway(TagSpecifications=tags("internet-gateway", f"{name}-igw"))["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(VpcId=vpc, InternetGatewayId=igw)
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=tags("route-table", f"{name}-rt-internet"))["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    rti = ec2.create_route_table(VpcId=vpc, TagSpecifications=tags("route-table", f"{name}-rt-isolated"))["RouteTable"]["RouteTableId"]
    d = dict(VPC=vpc, IGW=igw, RT=rt, RTI=rti)
    d["PRIV1"] = subnet(vpc, f"{n}.1.0/24", f"{name}-private-1", "private", AZS[0], rt)
    d["PRIV2"] = subnet(vpc, f"{n}.2.0/24", f"{name}-private-2", "private", AZS[1], rt)
    d["PUB1"] = subnet(vpc, f"{n}.11.0/24", f"{name}-public-1", "public", AZS[0], rt)
    d["ISO1"] = subnet(vpc, f"{n}.21.0/24", f"{name}-isolated-1", "isolated", AZS[0], rti)
    sg = ec2.create_security_group(VpcId=vpc, GroupName=f"{name}-sg", Description="nfw lab",
                                   TagSpecifications=tags("security-group", f"{name}-sg"))["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    d["SG"] = sg
    if scope != "none":
        for svc in ("ssm", "ssmmessages", "ec2messages", *extra_endpoints):
            ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Interface",
                                    ServiceName=f"com.amazonaws.{REGION}.{svc}",
                                    SubnetIds=[d["PRIV1"], d["PRIV2"]], SecurityGroupIds=[sg],
                                    PrivateDnsEnabled=True,
                                    TagSpecifications=tags("vpc-endpoint", f"{name}-{svc}"))
        ec2.create_vpc_endpoint(VpcId=vpc, ServiceName=f"com.amazonaws.{REGION}.s3",
                                RouteTableIds=[rt, rti], TagSpecifications=tags("vpc-endpoint", f"{name}-s3"))
    for k, v in d.items():
        st[f"{p}_{k}"] = v
    save_state(st)
    log(f"{name}: {vpc}")


mkvpc("A", "lab-a", "10.10", "lab", extra_endpoints=("ecs", "ecs-agent", "ecs-telemetry", "logs"))
mkvpc("B", "lab-b", "10.20", "lab")
mkvpc("T", "lab-target", "10.99", "none")

if not st.get("T_SG_OPEN"):
    ec2.authorize_security_group_ingress(GroupId=st["T_SG"], IpPermissions=[
        *[{"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]} for p in (22, 443, 8080)],
        *[{"IpProtocol": "udp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]} for p in (123, 9999)]])
    st["T_SG_OPEN"] = True
    save_state(st)

# ---------------------------------------------------------------- instances
TARGET_USERDATA = r"""#!/bin/bash
dnf install -y nginx openssl
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab-target" -keyout /etc/nginx/lab.key -out /etc/nginx/lab.crt
cat > /etc/nginx/conf.d/lab.conf <<'NG'
server { listen 443 ssl; ssl_certificate /etc/nginx/lab.crt; ssl_certificate_key /etc/nginx/lab.key;
         location / { return 200 "lab-target tls sni=$ssl_server_name host=$host\n"; } }
server { listen 8080; location / { return 200 "lab-target port-8080 host=$host\n"; } }
NG
systemctl enable --now nginx
cat > /usr/local/bin/udpecho.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    d, a = s.recvfrom(65535); s.sendto(d, a)
PY
for p in 123 9999; do systemd-run --unit udpecho-$p python3 /usr/local/bin/udpecho.py $p; done
"""

ECS_USERDATA = f"""#!/bin/bash
cat >> /etc/ecs/ecs.config <<EOF
ECS_CLUSTER={LAB}
ECS_IMAGE_PULL_BEHAVIOR=prefer-cached
EOF
"""


def launch(name, subnet_id, sg, public=False, userdata=None, ami=None, itype="t3.micro"):
    for attempt in range(6):
        try:
            kw = dict(ImageId=ami or AMI, InstanceType=itype, MinCount=1, MaxCount=1,
                      IamInstanceProfile={"Name": f"{LAB}-ec2"},
                      MetadataOptions={"HttpTokens": "required"},
                      TagSpecifications=tags("instance", name),
                      NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [sg],
                                          "AssociatePublicIpAddress": public}])
            if userdata:
                kw["UserData"] = userdata
            return ec2.run_instances(**kw)["Instances"][0]["InstanceId"]
        except ec2.exceptions.ClientError as e:
            if "Invalid IAM Instance Profile" in str(e) or "iamInstanceProfile" in str(e):
                time.sleep(10)
                continue
            raise
    raise RuntimeError("instance profile never propagated")


if "A_I_PRIV1" not in st:
    st["A_I_PRIV1"] = launch("lab-a-private-1", st["A_PRIV1"], st["A_SG"])
    st["A_I_PRIV2"] = launch("lab-a-private-2", st["A_PRIV2"], st["A_SG"])
    st["A_I_PUB1"] = launch("lab-a-public-1", st["A_PUB1"], st["A_SG"], public=True)
    st["A_I_ISO1"] = launch("lab-a-isolated-1", st["A_ISO1"], st["A_SG"])
    st["B_I_PRIV1"] = launch("lab-b-private-1", st["B_PRIV1"], st["B_SG"])
    st["T_I"] = launch("lab-target", st["T_PUB1"], st["T_SG"], public=True, userdata=TARGET_USERDATA)
    st["A_I_ECS"] = launch("lab-a-ecs-host", st["A_PRIV1"], st["A_SG"], userdata=ECS_USERDATA,
                           ami=ECS_AMI, itype="t3.small")
    save_state(st)
ids = [st[k] for k in ("A_I_PRIV1", "A_I_PRIV2", "A_I_PUB1", "A_I_ISO1", "B_I_PRIV1", "T_I", "A_I_ECS")]
ec2.get_waiter("instance_running").wait(InstanceIds=ids)
for k, ik in (("T_IP", "T_I"), ("A_PUB_IP", "A_I_PUB1")):
    st[k] = ec2.describe_instances(InstanceIds=[st[ik]])["Reservations"][0]["Instances"][0]["PublicIpAddress"]
for k in ("A_I_PRIV1", "A_I_PRIV2", "A_I_PUB1", "A_I_ISO1", "B_I_PRIV1", "A_I_ECS"):
    st[k + "_IP"] = ec2.describe_instances(InstanceIds=[st[k]])["Reservations"][0]["Instances"][0]["PrivateIpAddress"]
save_state(st)
log("instances running")

# ---------------------------------------------------------------- ECS
if "ECS_TASKDEF" not in st:
    ecs.create_cluster(clusterName=LAB, tags=[{"key": "lab", "value": LAB}])
    for g in ("/nfwlab/ecs",):
        try:
            logs.create_log_group(logGroupName=g)
        except logs.exceptions.ResourceAlreadyExistsException:
            pass
        logs.put_retention_policy(logGroupName=g, retentionInDays=7)
    td = ecs.register_task_definition(
        family=f"{LAB}-client", networkMode="awsvpc", requiresCompatibilities=["EC2"],
        executionRoleArn=st["TASK_EXEC_ROLE"], cpu="256", memory="256",
        containerDefinitions=[{
            "name": "client", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "essential": True, "command": ["sh", "-c", "echo idle"],
            "logConfiguration": {"logDriver": "awslogs", "options": {
                "awslogs-group": "/nfwlab/ecs", "awslogs-region": REGION,
                "awslogs-stream-prefix": "client"}}}],
        tags=[{"key": "lab", "value": LAB}])
    st["ECS_TASKDEF"] = td["taskDefinition"]["taskDefinitionArn"]
    st["ECS_CLUSTER"] = ecs.describe_clusters(clusters=[LAB])["clusters"][0]["clusterArn"]
    save_state(st)

# ---------------------------------------------------------------- logs
for g in ("/nfwlab/alert", "/nfwlab/flow", "/nfwlab/tls", "/nfwlab/vpcflow"):
    try:
        logs.create_log_group(logGroupName=g)
    except logs.exceptions.ResourceAlreadyExistsException:
        pass
    logs.put_retention_policy(logGroupName=g, retentionInDays=7)
if "FLOWLOGS" not in st:
    r = ec2.create_flow_logs(
        ResourceType="VPC", ResourceIds=[st["A_VPC"], st["B_VPC"]], TrafficType="ALL",
        LogDestinationType="cloud-watch-logs", LogGroupName="/nfwlab/vpcflow",
        DeliverLogsPermissionArn=st["FL_ROLE"], MaxAggregationInterval=60,
        LogFormat="${version} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} "
                  "${protocol} ${packets} ${bytes} ${action} ${flow-direction} ${traffic-path}")
    st["FLOWLOGS"] = r["FlowLogIds"]
    save_state(st)
log("build complete")
print(json.dumps({k: v for k, v in st.items() if k.endswith("_IP")}, indent=1))

#!/usr/bin/env python3
"""Стенд ENA на EC2 без AWS CLI: подпись SigV4 и вызовы EC2 и EBS direct API.

    tools/aws.py upload IMG NAME        образ → снимок EBS (EBS direct API) → UEFI AMI; печатает id AMI
    tools/aws.py run AMI TYPE PORT...   машина в подсети по умолчанию с публичным адресом;
                                        группа безопасности пускает PORT только с адреса этой машины;
                                        печатает "id адрес"
    tools/aws.py console ID             последний вывод COM1 (GetConsoleOutput, на Nitro — почти живой)
    tools/aws.py key PUBFILE            импортировать открытый ключ SSH; печатает имя ключа
    tools/aws.py group PORT...          группа безопасности: PORT с адреса этой машины (+PORT —
                                        с любого адреса: проверка HTTP-01 у Let's Encrypt), любой
                                        трафик между машинами группы; печатает id группы
    tools/aws.py eip                    выделить Elastic IP; печатает "id адрес"
    tools/aws.py associate ID ALLOC     привязать Elastic IP ALLOC к машине ID
    tools/aws.py vpc TYPE...            своя сеть стенда 172.31.0.0/16 с IPv6 в зоне, где есть все
                                        TYPE; печатает подсеть IPv6 (/64). Пока она есть, group и
                                        launch работают в ней, а не в сети по умолчанию; адрес
                                        IPv6 машины — AWS_IPV6 у launch. Удаляет её down
    tools/aws.py launch AMI TYPE GROUP [KEY]
                                        машина (AMI или linux — последний Amazon Linux 2023)
                                        в группе GROUP; печатает "id публичный частный".
                                        AWS_EMPTY_DISKS="sdf sdg" — с пустыми томами по 2 ГиБ под
                                        этими именами, они удаляются вместе с машиной
    tools/aws.py restart ID             остановить принудительно (как сбой питания) и запустить;
                                        печатает "публичный частный"
    tools/aws.py snapshot IMG NAME      образ диска → снимок EBS; печатает id снимка
    tools/aws.py launch-disk AMI TYPE GROUP SNAP [KEY]
                                        как launch, плюс том из снимка SNAP под /dev/sdf, который
                                        переживает машину (удаляет его down); печатает
                                        "id публичный частный том"
    tools/aws.py attach ID VOLUME       подключить том под /dev/sdf, затем остановить и снова
                                        запустить машину (диски ядро ищет при загрузке);
                                        печатает "публичный частный"
    tools/aws.py terminate ID           удалить машину и дождаться этого (тома без
                                        DeleteOnTermination остаются)
    tools/aws.py list                   ресурсы стенда (тег wsos-test=1)
    tools/aws.py down                   удалить все ресурсы стенда и дождаться удаления машин

Ключи — AWS_KEY и AWS_SECRET из окружения или .env (значения не печатаются), регион —
AWS_REGION (по умолчанию eu-north-1). Всё, что создаёт скрипт, помечено тегом wsos-test=1,
и down удаляет только помеченное.
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

TAG = ("wsos-test", "1")
REGION = os.environ.get("AWS_REGION", "eu-north-1")


def credentials():
    key, secret = os.environ.get("AWS_KEY"), os.environ.get("AWS_SECRET")
    env = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
    if (not key or not secret) and os.path.exists(env):
        for line in open(env, encoding="utf-8"):
            m = re.match(r"\s*(AWS_KEY|AWS_SECRET)\s*=\s*(.*)", line)
            if m:
                value = m.group(2).strip().strip('"').strip("'")
                if m.group(1) == "AWS_KEY":
                    key = key or value
                else:
                    secret = secret or value
    if not key or not secret:
        sys.exit("нет AWS_KEY и AWS_SECRET (окружение или .env)")
    return key, secret


KEY, SECRET = credentials()


class AwsError(Exception):
    def __init__(self, status, code, message):
        super().__init__(f"{status} {code}: {message}")
        self.code = code


def request(method, service, host, path, body=b"", headers=None, query=""):
    headers = {k.lower(): v.strip() for k, v in (headers or {}).items()}
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload = hashlib.sha256(body).hexdigest()
    headers.update({"host": host, "x-amz-date": amz, "x-amz-content-sha256": payload})
    names = sorted(headers)
    canonical = "\n".join([method, path, query, "".join(f"{k}:{headers[k]}\n" for k in names),
                           ";".join(names), payload])
    scope = f"{day}/{REGION}/{service}/aws4_request"
    to_sign = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n" + hashlib.sha256(canonical.encode()).hexdigest()
    k = ("AWS4" + SECRET).encode()
    for part in (day, REGION, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    sent = {k: v for k, v in headers.items() if k != "host"}
    sent["authorization"] = (f"AWS4-HMAC-SHA256 Credential={KEY}/{scope}, "
                             f"SignedHeaders={';'.join(names)}, Signature={signature}")
    url = f"https://{host}{path}" + (f"?{query}" if query else "")
    req = urllib.request.Request(url, data=body if method in ("POST", "PUT") else None, method=method,
                                 headers=sent)
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            code = (re.findall(r"<Code>(.*?)</Code>", text) or re.findall(r'"__type"\s*:\s*"([^"]+)"', text)
                    or [str(e.code)])[0]
            message = (re.findall(r"<Message>(.*?)</Message>", text)
                       or re.findall(r'"[mM]essage"\s*:\s*"([^"]*)"', text) or [""])[0]
            if e.code in (429, 500, 502, 503, 504) or code in ("RequestLimitExceeded", "Throttling"):
                time.sleep(2 ** attempt)
                continue
            raise AwsError(e.code, code, message) from None
        except (urllib.error.URLError, TimeoutError):
            if attempt == 4:
                raise
            time.sleep(2 ** attempt)
    raise AwsError(0, "Retries", "повторы исчерпаны")


def strip(tree):
    for el in tree.iter():
        el.tag = el.tag.split("}", 1)[-1]
    return tree


def ec2(action, **params):
    params = {"Action": action, "Version": "2016-11-15", **{k: str(v) for k, v in params.items()}}
    body = urllib.parse.urlencode(params).encode()
    xml = request("POST", "ec2", f"ec2.{REGION}.amazonaws.com", "/", body,
                  {"content-type": "application/x-www-form-urlencoded; charset=utf-8"})
    return strip(ET.fromstring(xml))


def ebs(method, path, body=b"", headers=None):
    out = request(method, "ebs", f"ebs.{REGION}.amazonaws.com", path, body, headers)
    return json.loads(out) if out else {}


def tagged(resource, prefix="TagSpecification.1"):
    return {f"{prefix}.ResourceType": resource, f"{prefix}.Tag.1.Key": TAG[0], f"{prefix}.Tag.1.Value": TAG[1]}


TAG_FILTER = {"Filter.1.Name": f"tag:{TAG[0]}", "Filter.1.Value.1": TAG[1]}


def texts(tree, path):
    return [el.text for el in tree.iterfind(path)]


def wait(what, check, timeout=900, step=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if check():
            return
        time.sleep(step)
    sys.exit(f"не дождались: {what}")


def upload(image, name):
    snap = snapshot(image, name)
    ami = ec2("RegisterImage", Name=name, Architecture="x86_64", VirtualizationType="hvm",
              BootMode="uefi", EnaSupport="true", RootDeviceName="/dev/xvda",
              **{"BlockDeviceMapping.1.DeviceName": "/dev/xvda",
                 "BlockDeviceMapping.1.Ebs.SnapshotId": snap,
                 "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "true",
                 "BlockDeviceMapping.1.Ebs.VolumeType": "gp3"},
              **tagged("image")).findtext("imageId")
    print(ami)


def snapshot(image, name):
    data = open(image, "rb").read()
    gib = max(1, -(-len(data) // 2**30))
    started = ebs("POST", "/snapshots", json.dumps({
        "VolumeSize": gib, "Description": f"WS-OS {name}", "Timeout": 60,
        "Tags": [{"Key": TAG[0], "Value": TAG[1]}, {"Key": "Name", "Value": name}],
    }).encode(), {"content-type": "application/json"})
    snap, block = started["SnapshotId"], started["BlockSize"]
    print(f"снимок {snap}: {len(data) // 2**20} МиБ блоками по {block // 1024} КиБ", file=sys.stderr)
    digests, count = [], 0
    for index in range(-(-len(data) // block)):
        chunk = data[index * block:(index + 1) * block].ljust(block, b"\0")
        if not chunk.strip(b"\0"):
            continue  # нулевые блоки не пишутся: в снимке они и так нули
        digest = hashlib.sha256(chunk).digest()
        ebs("PUT", f"/snapshots/{snap}/blocks/{index}", chunk, {
            "content-type": "application/octet-stream", "x-amz-data-length": str(block),
            "x-amz-checksum": base64.b64encode(digest).decode(), "x-amz-checksum-algorithm": "SHA256",
        })
        digests.append(digest)
        count += 1
    ebs("POST", f"/snapshots/completion/{snap}", b"", {
        "x-amz-changedblockscount": str(count),
        "x-amz-checksum": base64.b64encode(hashlib.sha256(b"".join(digests)).digest()).decode(),
        "x-amz-checksum-algorithm": "SHA256", "x-amz-checksum-aggregation-method": "LINEAR",
    })
    wait("снимок готов", lambda: texts(ec2("DescribeSnapshots", **{"SnapshotId.1": snap}),
                                       ".//snapshotSet/item/status") == ["completed"])
    return snap


def my_address():
    with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=20) as r:
        ip = r.read().decode().strip()
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
        sys.exit("не удалось узнать свой адрес")
    return ip


def default_vpc():
    vpc = texts(ec2("DescribeVpcs", **{"Filter.1.Name": "isDefault", "Filter.1.Value.1": "true"}),
                ".//vpcSet/item/vpcId")
    if not vpc:
        sys.exit("в регионе нет VPC по умолчанию")
    return vpc[0]


def stand_vpc():
    """Своя сеть стенда (`vpc`), если она есть."""
    return (texts(ec2("DescribeVpcs", **TAG_FILTER), ".//vpcSet/item/vpcId") or [None])[0]


def vpc(types):
    """Сеть с IPv6: у сети по умолчанию его нет, а менять её ради стенда нельзя."""
    zones = None
    for t in types:
        tree = ec2("DescribeInstanceTypeOfferings", LocationType="availability-zone",
                   **{"Filter.1.Name": "instance-type", "Filter.1.Value.1": t})
        found = set(texts(tree, ".//instanceTypeOfferingSet/item/location"))
        zones = found if zones is None else zones & found
    if not zones:
        sys.exit(f"нет зоны со всеми типами: {' '.join(types)}")
    vid = ec2("CreateVpc", CidrBlock="172.31.0.0/16", AmazonProvidedIpv6CidrBlock="true", **tagged("vpc")).findtext(".//vpcId")
    block = []

    def ready():
        tree = ec2("DescribeVpcs", **{"VpcId.1": vid})
        block[:] = [i.findtext("ipv6CidrBlock") for i in tree.iterfind(".//ipv6CidrBlockAssociationSet/item")
                    if i.findtext("ipv6CidrBlockState/state") == "associated"]
        return bool(block)
    wait("сеть получила IPv6", ready, 120)
    prefix = block[0].split("/")[0] + "/64"
    subnet = ec2("CreateSubnet", VpcId=vid, CidrBlock="172.31.0.0/20", Ipv6CidrBlock=prefix,
                 AvailabilityZone=min(zones), **tagged("subnet")).findtext(".//subnetId")
    gateway = ec2("CreateInternetGateway", **tagged("internet-gateway")).findtext(".//internetGatewayId")
    ec2("AttachInternetGateway", InternetGatewayId=gateway, VpcId=vid)
    table = texts(ec2("DescribeRouteTables", **{"Filter.1.Name": "vpc-id", "Filter.1.Value.1": vid}),
                  ".//routeTableSet/item/routeTableId")[0]
    ec2("CreateRoute", RouteTableId=table, GatewayId=gateway, DestinationCidrBlock="0.0.0.0/0")
    ec2("CreateRoute", RouteTableId=table, GatewayId=gateway, DestinationIpv6CidrBlock="::/0")
    print(f"сеть {vid}, подсеть {subnet}, зона {min(zones)}", file=sys.stderr)
    return prefix


def group(ports):
    """Группа: порты `ports` с адреса этой машины и любой трафик между машинами группы."""
    me = my_address()
    world = {p[1:] for p in ports if p.startswith("+")}
    ports = [p.lstrip("+") for p in ports]
    gid = ec2("CreateSecurityGroup", GroupName=f"wsos-test-{int(time.time())}", VpcId=stand_vpc() or default_vpc(),
              GroupDescription="WS-OS ENA stand", **tagged("security-group")).findtext("groupId")
    rules = {}
    for i, port in enumerate(ports, 1):
        rules.update({f"IpPermissions.{i}.IpProtocol": "tcp", f"IpPermissions.{i}.FromPort": port,
                      f"IpPermissions.{i}.ToPort": port,
                      f"IpPermissions.{i}.IpRanges.1.CidrIp": "0.0.0.0/0" if port in world else f"{me}/32"})
    i = len(ports) + 1
    # Между машинами группы — всё, включая ICMP (ping крупными кадрами).
    rules.update({f"IpPermissions.{i}.IpProtocol": "-1", f"IpPermissions.{i}.Groups.1.GroupId": gid})
    ec2("AuthorizeSecurityGroupIngress", GroupId=gid, **rules)
    return gid


def linux_ami():
    """Последний Amazon Linux 2023 (x86_64) от Amazon."""
    tree = ec2("DescribeImages", **{"Owner.1": "amazon", "Filter.1.Name": "name",
                                    "Filter.1.Value.1": "al2023-ami-2023.*-kernel-*-x86_64",
                                    "Filter.2.Name": "state", "Filter.2.Value.1": "available"})
    images = [(el.findtext("creationDate"), el.findtext("imageId")) for el in tree.iterfind(".//imagesSet/item")]
    if not images:
        sys.exit("не найден образ Amazon Linux 2023")
    return max(images)[1]


def eip():
    tree = ec2("AllocateAddress", Domain="vpc", **tagged("elastic-ip"))
    return tree.findtext("allocationId"), tree.findtext("publicIp")


def associate(instance, allocation):
    ec2("AssociateAddress", InstanceId=instance, AllocationId=allocation)


def import_key(pubfile):
    name = f"wsos-test-{int(time.time())}"
    material = base64.b64encode(open(pubfile, "rb").read().strip()).decode()
    ec2("ImportKeyPair", KeyName=name, PublicKeyMaterial=material, **tagged("key-pair"))
    return name


def launch(ami, itype, gid, key=None, disk=None):
    if ami == "linux":
        ami = linux_ami()
    own = stand_vpc()
    default = {} if own else {"Filter.2.Name": "default-for-az", "Filter.2.Value.1": "true"}
    subnets = texts(ec2("DescribeSubnets", **{"Filter.1.Name": "vpc-id", "Filter.1.Value.1": own or default_vpc()}, **default),
                    ".//subnetSet/item/subnetId")
    extra = {"CreditSpecification.CpuCredits": "standard"} if itype.startswith("t") else {}
    if key:
        extra["KeyName"] = key
    if os.environ.get("AWS_IPV6"):
        extra["NetworkInterface.1.Ipv6Addresses.1.Ipv6Address"] = os.environ["AWS_IPV6"]
    if disk:
        # Том данных: переживает машину, чтобы следующая подключила его снова.
        extra.update({"BlockDeviceMapping.1.DeviceName": "/dev/sdf",
                      "BlockDeviceMapping.1.Ebs.SnapshotId": disk,
                      "BlockDeviceMapping.1.Ebs.VolumeType": "gp3",
                      "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "false"})
    for i, name in enumerate(os.environ.get("AWS_EMPTY_DISKS", "").split(), 2):
        extra.update({f"BlockDeviceMapping.{i}.DeviceName": f"/dev/{name}",
                      f"BlockDeviceMapping.{i}.Ebs.VolumeSize": 2,
                      f"BlockDeviceMapping.{i}.Ebs.VolumeType": "gp3",
                      f"BlockDeviceMapping.{i}.Ebs.DeleteOnTermination": "true"})
    last = None
    for subnet in subnets:
        try:
            tree = ec2("RunInstances", ImageId=ami, InstanceType=itype, MinCount=1, MaxCount=1,
                       InstanceInitiatedShutdownBehavior="terminate",
                       **{"NetworkInterface.1.DeviceIndex": 0, "NetworkInterface.1.SubnetId": subnet,
                          "NetworkInterface.1.AssociatePublicIpAddress": "true",
                          "NetworkInterface.1.SecurityGroupId.1": gid},
                       **tagged("instance"), **tagged("volume", "TagSpecification.2"), **extra)
            break
        except AwsError as e:
            if e.code != "Unsupported":
                raise
            last = e
    else:
        sys.exit(f"тип {itype} недоступен в подсетях по умолчанию: {last}")
    instance = tree.findtext(".//instancesSet/item/instanceId")
    address = []

    def running():
        d = ec2("DescribeInstances", **{"InstanceId.1": instance})
        address[:] = texts(d, ".//instancesSet/item/ipAddress") + texts(d, ".//instancesSet/item/privateIpAddress")
        return texts(d, ".//instancesSet/item/instanceState/name") == ["running"] and len(address) == 2
    wait("машина запущена", running, 300)
    return instance, address[0], address[1]


def addresses(instance):
    d = ec2("DescribeInstances", **{"InstanceId.1": instance})
    return (texts(d, ".//instancesSet/item/instanceState/name"),
            texts(d, ".//instancesSet/item/ipAddress") + texts(d, ".//instancesSet/item/privateIpAddress"))


def data_volume(instance):
    d = ec2("DescribeInstances", **{"InstanceId.1": instance})
    for item in d.iterfind(".//blockDeviceMapping/item"):
        if item.findtext("deviceName") == "/dev/sdf":
            return item.findtext("ebs/volumeId")
    sys.exit("у машины нет тома /dev/sdf")


def attach(instance, volume):
    ec2("AttachVolume", InstanceId=instance, VolumeId=volume, Device="/dev/sdf")
    wait("том подключён", lambda: texts(ec2("DescribeVolumes", **{"VolumeId.1": volume}),
                                         ".//volumeSet/item/attachmentSet/item/status") == ["attached"])
    return restart(instance)


def restart(instance):
    # WS-OS не отвечает на мягкую остановку ACPI: принудительно.
    ec2("StopInstances", Force="true", **{"InstanceId.1": instance})
    wait("машина остановлена", lambda: addresses(instance)[0] == ["stopped"], 600)
    ec2("StartInstances", **{"InstanceId.1": instance})
    wait("машина запущена", lambda: (lambda st, ad: st == ["running"] and len(ad) == 2)(*addresses(instance)), 300)
    return addresses(instance)[1]


def terminate(instance):
    ec2("TerminateInstances", **{"InstanceId.1": instance})
    wait("машина удалена", lambda: addresses(instance)[0] == ["terminated"], 600)


def run(ami, itype, ports):
    instance, public, _ = launch(ami, itype, group(ports))
    print(instance, public)


def console(instance):
    out = ec2("GetConsoleOutput", InstanceId=instance, Latest="true").findtext("output") or ""
    sys.stdout.write(base64.b64decode(out).decode(errors="replace"))


def resources():
    live = {"Filter.2.Name": "instance-state-name", "Filter.2.Value.1": "pending", "Filter.2.Value.2": "running",
            "Filter.2.Value.3": "stopping", "Filter.2.Value.4": "stopped", "Filter.2.Value.5": "shutting-down"}
    return {
        "instances": texts(ec2("DescribeInstances", **TAG_FILTER, **live), ".//instancesSet/item/instanceId"),
        "images": texts(ec2("DescribeImages", **{"Owner.1": "self"}, **TAG_FILTER), ".//imagesSet/item/imageId"),
        "snapshots": texts(ec2("DescribeSnapshots", **{"Owner.1": "self"}, **TAG_FILTER),
                           ".//snapshotSet/item/snapshotId"),
        "groups": texts(ec2("DescribeSecurityGroups", **TAG_FILTER), ".//securityGroupInfo/item/groupId"),
        "keys": texts(ec2("DescribeKeyPairs", **TAG_FILTER), ".//keySet/item/keyName"),
        "volumes": texts(ec2("DescribeVolumes", **TAG_FILTER), ".//volumeSet/item/volumeId"),
        "addresses": texts(ec2("DescribeAddresses", **TAG_FILTER), ".//addressesSet/item/allocationId"),
        "subnets": texts(ec2("DescribeSubnets", **TAG_FILTER), ".//subnetSet/item/subnetId"),
        "gateways": texts(ec2("DescribeInternetGateways", **TAG_FILTER), ".//internetGatewaySet/item/internetGatewayId"),
        "vpcs": texts(ec2("DescribeVpcs", **TAG_FILTER), ".//vpcSet/item/vpcId"),
    }


def down():
    r = resources()
    if r["instances"]:
        ec2("TerminateInstances", **{f"InstanceId.{i}": x for i, x in enumerate(r["instances"], 1)})
        print("удаляются машины:", *r["instances"], file=sys.stderr)
        wait("машины удалены", lambda: not resources()["instances"], 600)
    for x in r["volumes"]:
        # Том с DeleteOnTermination=false остаётся после машины; удаляется,
        # когда освободится. Корневой том (тот же тег) уходит вместе с машиной.
        try:
            wait(f"том {x} свободен", lambda: texts(ec2("DescribeVolumes", **{"VolumeId.1": x}),
                                                     ".//volumeSet/item/status") in (["available"], ["deleting"], []), 300)
            ec2("DeleteVolume", VolumeId=x)
        except AwsError as e:
            if e.code != "InvalidVolume.NotFound":
                raise
    for x in r["addresses"]:
        ec2("ReleaseAddress", AllocationId=x)  # привязка снята вместе с машиной
    for x in r["images"]:
        ec2("DeregisterImage", ImageId=x)
    for x in r["snapshots"]:
        ec2("DeleteSnapshot", SnapshotId=x)
    for x in r["keys"]:
        ec2("DeleteKeyPair", KeyName=x)
    for x in r["groups"]:
        for attempt in range(12):  # группа освобождается не сразу после удаления машины
            try:
                ec2("DeleteSecurityGroup", GroupId=x)
                break
            except AwsError as e:
                if e.code != "DependencyViolation" or attempt == 11:
                    raise
                time.sleep(10)
    for x in r["subnets"]:
        ec2("DeleteSubnet", SubnetId=x)
    for x in r["gateways"]:
        for v in r["vpcs"]:
            try:
                ec2("DetachInternetGateway", InternetGatewayId=x, VpcId=v)
            except AwsError as e:
                if e.code != "Gateway.NotAttached":
                    raise
        ec2("DeleteInternetGateway", InternetGatewayId=x)
    for x in r["vpcs"]:
        ec2("DeleteVpc", VpcId=x)
    left = resources()
    print("осталось:", {k: v for k, v in left.items() if v} or "ничего")
    if any(left.values()):
        sys.exit(1)


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "upload" and len(argv) == 4:
        upload(argv[2], argv[3])
    elif cmd == "run" and len(argv) >= 5:
        run(argv[2], argv[3], argv[4:])
    elif cmd == "console" and len(argv) == 3:
        console(argv[2])
    elif cmd == "key" and len(argv) == 3:
        print(import_key(argv[2]))
    elif cmd == "group" and len(argv) >= 3:
        print(group(argv[2:]))
    elif cmd == "vpc" and len(argv) >= 3:
        print(vpc(argv[2:]))
    elif cmd == "launch" and len(argv) in (5, 6):
        print(*launch(argv[2], argv[3], argv[4], argv[5] if len(argv) == 6 else None))
    elif cmd == "snapshot" and len(argv) == 4:
        print(snapshot(argv[2], argv[3]))
    elif cmd == "launch-disk" and len(argv) in (6, 7):
        instance, public, private = launch(argv[2], argv[3], argv[4], argv[6] if len(argv) == 7 else None, argv[5])
        print(instance, public, private, data_volume(instance))
    elif cmd == "attach" and len(argv) == 4:
        print(*attach(argv[2], argv[3]))
    elif cmd == "restart" and len(argv) == 3:
        print(*restart(argv[2]))
    elif cmd == "terminate" and len(argv) == 3:
        terminate(argv[2])
    elif cmd == "eip" and len(argv) == 2:
        print(*eip())
    elif cmd == "associate" and len(argv) == 4:
        associate(argv[2], argv[3])
    elif cmd == "list":
        print({k: v for k, v in resources().items() if v} or "ничего")
    elif cmd == "down":
        down()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except AwsError as e:
        sys.exit(f"AWS: {e}")

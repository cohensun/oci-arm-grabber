#!/usr/bin/env python3
"""Oracle Always Free ARM capacity watcher for cc-desk-tunnel.

Runs once per invocation. Repeats are driven by an external scheduler
(GitHub Actions cron). When capacity becomes available it creates the
pre-agreed VM.Standard.A1.Flex instance, opens TCP 8787, sends a QQ mail
notification, and marks the instance as notified so later runs stay quiet.
"""
import os
import smtplib
import ssl
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage

import oci
from oci.exceptions import ServiceError

REGION = "ap-tokyo-1"
COMPARTMENT_ID = "ocid1.tenancy.oc1..aaaaaaaa2eomnrgbbocxharwftvvblkxqwjmwkp2quvt4ipxvi2iwxkb4waa"
AVAILABILITY_DOMAIN = "OMhl:AP-TOKYO-1-AD-1"
IMAGE_ID = "ocid1.image.oc1.ap-tokyo-1.aaaaaaaaluplulk3fn5o7zup5kye6n4dysaqn4dsrkpn47ghj3qcw7ronefq"
SUBNET_ID = "ocid1.subnet.oc1.ap-tokyo-1.aaaaaaaazaygqti3pkddmkehj3lllxehwyw4wket4e3wdxcgcmtbxt4fg6jq"
VCN_ID = "ocid1.vcn.oc1.ap-tokyo-1.amaaaaaadclnaqqaadgqhypdq64dvbue7jf55m6djgaadhkkmzpbztpsakda"

DISPLAY_NAME = "cc-desk-tunnel-server"
SHAPE = "VM.Standard.A1.Flex"
OCPUS = 2
MEMORY_GB = 12
BOOT_VOLUME_GB = 50  # inside the 200GB Always Free block storage allowance
SSH_PUBLIC_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP9W4Z4ytHwKN7CTTBJzoeiHp4wlQQiVFW4ogdzAp/pf "
    "cc-desk-tunnel-oracle"
)
TUNNEL_PORT = 8787
COMPLETED = False


def log(msg):
    print(f"[{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}] {msg}", flush=True)


def load_config():
    path = os.environ.get("OCI_CONFIG_FILE", oci.config.DEFAULT_LOCATION)
    cfg = oci.config.from_file(path, "DEFAULT")
    cfg["region"] = REGION
    return cfg


def find_existing(compute):
    for inst in compute.list_instances(COMPARTMENT_ID).data:
        if inst.display_name == DISPLAY_NAME:
            return inst
    return None


def is_capacity_error(exc):
    if not isinstance(exc, ServiceError):
        return False
    msg = (str(exc) + " " + str(getattr(exc, "message", ""))).lower()
    return "out of capacity" in msg or "insufficient capacity" in msg or ("capacity" in msg and exc.status in (400, 500))


def launch_instance(compute):
    details = oci.core.models.LaunchInstanceDetails(
        availability_domain=AVAILABILITY_DOMAIN,
        compartment_id=COMPARTMENT_ID,
        display_name=DISPLAY_NAME,
        shape=SHAPE,
        shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
            ocpus=OCPUS,
            memory_in_gbs=MEMORY_GB,
        ),
        source_details=oci.core.models.InstanceSourceViaImageDetails(
            image_id=IMAGE_ID,
            boot_volume_size_in_gbs=BOOT_VOLUME_GB,
        ),
        create_vnic_details=oci.core.models.CreateVnicDetails(
            subnet_id=SUBNET_ID,
            assign_public_ip=True,
            display_name=f"{DISPLAY_NAME}-vnic",
        ),
        metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
        freeform_tags={"purpose": "cc-desk-tunnel", "notified": "false"},
    )
    return compute.launch_instance(details).data


def wait_for_public_ip(compute, network, instance_id, timeout_seconds=420):
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        inst = compute.get_instance(instance_id).data
        if inst.lifecycle_state == "RUNNING":
            for att in compute.list_vnic_attachments(COMPARTMENT_ID, instance_id=instance_id).data:
                vnic = network.get_vnic(att.vnic_id).data
                if vnic.public_ip:
                    return vnic.public_ip
        time.sleep(10)
    return None


def open_tunnel_port(network):
    """Idempotently allow TCP 8787 from the internet on the VCN security lists."""
    for seclist in network.list_security_lists(COMPARTMENT_ID, vcn_id=VCN_ID).data:
        rules = list(seclist.ingress_security_rules or [])
        already = False
        for r in rules:
            tcp = r.tcp_options
            if (
                r.protocol == "6"
                and tcp is not None
                and tcp.destination_port_range is not None
                and tcp.destination_port_range.min == TUNNEL_PORT
                and tcp.destination_port_range.max == TUNNEL_PORT
            ):
                already = True
                break
        if already:
            log(f"security list {seclist.display_name}: TCP {TUNNEL_PORT} already open")
            continue
        rules.append(
            oci.core.models.IngressSecurityRule(
                protocol="6",
                source="0.0.0.0/0",
                source_type="CIDR_BLOCK",
                tcp_options=oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(min=TUNNEL_PORT, max=TUNNEL_PORT)
                ),
                description="cc-desk-tunnel WSS port",
            )
        )
        network.update_security_list(
            seclist.id,
            oci.core.models.UpdateSecurityListDetails(ingress_security_rules=rules),
        )
        log(f"security list {seclist.display_name}: opened TCP {TUNNEL_PORT}")


def mark_notified(compute, instance_id, tags):
    tags = dict(tags or {})
    tags["notified"] = "true"
    compute.update_instance(instance_id, oci.core.models.UpdateInstanceDetails(freeform_tags=tags))


def send_mail(public_ip, instance_id):
    user = os.environ.get("QQ_EMAIL_USER")
    auth = os.environ.get("QQ_EMAIL_AUTH_CODE")
    recipient = os.environ.get("QQ_EMAIL_TO") or user
    if not user or not auth:
        log("QQ SMTP credentials not configured; skipping email notification")
        return False
    msg = EmailMessage()
    test_mode = os.environ.get("TEST_EMAIL_ONLY") == "1"
    msg["Subject"] = ("【测试·忽略】" if test_mode else "") + "Oracle ARM 实例通知 - cc-desk-tunnel-server"
    msg["From"] = user
    msg["To"] = recipient
    intro = (
        "这是一封测试邮件，实例尚未创建，ARM 容量仍未确认恢复。\n\n"
        if test_mode
        else "ARM 容量已恢复，实例确实创建成功。\n\n"
    )
    msg.set_content(
        f"孙教授，\n\n{intro}"
        f"实例名称：{DISPLAY_NAME}\n"
        f"公网 IP：{public_ip}\n"
        f"实例 OCID：{instance_id}\n"
        f"区域/可用区：{REGION} / AD-1\n"
        f"规格：{SHAPE}，{OCPUS} OCPU / {MEMORY_GB}GB\n"
        f"安全组已放行 TCP {TUNNEL_PORT}。\n\n"
        f"下一步：SSH 登录 {public_ip}，安装 Docker 与 cc-desk-tunnel 服务端。\n"
        f"SSH 私钥位置：.deploy-keys/ccdt_oracle_ed25519\n\n"
        f"时间：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
    )
    context = ssl.create_default_context()
    with smtplib.SMTP_SSL("smtp.qq.com", 465, context=context, timeout=30) as smtp:
        smtp.login(user, auth)
        smtp.send_message(msg)
    log(f"notification email sent to {recipient}")
    return True


def main():
    global COMPLETED
    if os.environ.get("TEST_EMAIL_ONLY") == "1":
        log("test mode: sending a sample notification only")
        send_mail("TEST-PUBLIC-IP", "ocid1.instance.test")
        return 0

    cfg = load_config()
    compute = oci.core.ComputeClient(cfg)
    network = oci.core.VirtualNetworkClient(cfg)

    existing = find_existing(compute)
    if existing:
        tags = existing.freeform_tags or {}
        if tags.get("notified") == "true":
            log(f"{DISPLAY_NAME} already exists and was notified; nothing to do")
            COMPLETED = True
            return 0
        log(f"{DISPLAY_NAME} exists ({existing.lifecycle_state}); sending notification")
        ip = wait_for_public_ip(compute, network, existing.id)
        if ip:
            open_tunnel_port(network)
            if send_mail(ip, existing.id):
                mark_notified(compute, existing.id, tags)
                COMPLETED = True
        return 0

    log("no existing instance; attempting to launch in AD-1")
    try:
        instance = launch_instance(compute)
    except ServiceError as exc:
        if getattr(exc, "status", None) == 429:
            log("OCI API rate limited; will retry on the next scheduled run")
            return 0
        if is_capacity_error(exc):
            log("still out of capacity; will retry on the next scheduled run")
            return 0
        log(f"launch failed with a non-capacity error: {exc}")
        return 1

    log(f"launch accepted: {instance.id} ({instance.lifecycle_state})")
    ip = wait_for_public_ip(compute, network, instance.id)
    if not ip:
        log("instance launched but public IP not ready yet; notification will be retried next run")
        return 0
    open_tunnel_port(network)
    if send_mail(ip, instance.id):
        mark_notified(compute, instance.id, instance.freeform_tags)
        COMPLETED = True
    log(f"DONE - public IP {ip}")
    return 0


if __name__ == "__main__":
    loop_seconds = int(os.environ.get("LOOP_SECONDS", "0") or 0)
    if loop_seconds <= 0:
        sys.exit(main())
    log(f"continuous watch mode: interval {loop_seconds}s")
    while True:
        try:
            main()
        except Exception as exc:
            log(f"unexpected error, will retry: {exc}")
        if COMPLETED:
            log("success confirmed; watcher exiting")
            break
        time.sleep(loop_seconds)

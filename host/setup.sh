#!/usr/bin/env bash
# setup.sh — user data for the audit-room HOST (arm64, Amazon Linux 2023): nitro-cli, docker, the enclave allocator, and the egress
# forwarder as a service. The host files come from the operator's S3 prefix (its launch puts AR_BUCKET / AR_PREFIX before this).
set -x
BUCKET="${AR_BUCKET:?the operator names its bucket (AR_BUCKET)}"; PREFIX="${AR_PREFIX:-audit-room}"; REGION="${AR_REGION:-eu-central-1}"; H=/home/ec2-user
# nitro-cli PINNED to the build enclave's (infra/build-enclave/Dockerfile): its kernel blobs are part of PCR0, so a host on another version
# makes a PCR0 no build enclave can reproduce
dnf install -y aws-nitro-enclaves-cli-1.4.4-0.amzn2023 aws-nitro-enclaves-cli-devel-1.4.4-0.amzn2023 docker
usermod -aG ne,docker ec2-user 2>/dev/null || true
systemctl enable --now docker
mkdir -p /etc/nitro_enclaves
# 4608 MiB for the enclave (it asks 4096 — the history, its repository and one archive at a time); the host keeps ~3.4 GiB: an image
# build beside a 6.4 GiB reservation ran the 8 GiB host out of memory (2026-11-23: SSM went silent mid-build)
printf -- '---\nmemory_mib: 4608\ncpu_count: 2\n' > /etc/nitro_enclaves/allocator.yaml
systemctl enable --now nitro-enclaves-allocator.service
mkdir -p "$H/auditroom"
for f in parent.py make-eif.sh run-enclave.sh; do aws s3 cp --only-show-errors "s3://$BUCKET/$PREFIX/host/$f" "$H/$f" --region "$REGION"; done
chmod +x "$H"/*.sh "$H/parent.py"; chown -R ec2-user:ec2-user "$H"
cat > /etc/systemd/system/auditroom-egress.service <<UNIT
[Unit]
Description=audit room: the enclave's egress to Tinfoil (vsock 8001/8002)
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 $H/parent.py egress
Restart=always
User=ec2-user
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload; systemctl enable --now auditroom-egress.service

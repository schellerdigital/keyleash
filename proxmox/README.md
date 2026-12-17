# keyleash auf Proxmox VE

Proxmox ist ein Debian: Der Linux-Agent läuft auf dem Host direkt mit dem echten TPM (`/dev/tpmrm0`),
unter einem eigenen Dienstkonto `keyleash` (Gruppe `tss`), nicht als root.

**Ehrlich eingeordnet:** Root auf dem Host kann laufende VMs und ihre Disks weiterhin verschlüsseln oder
löschen – dagegen helfen unveränderliche Sicherungen. keyleash sorgt dafür, dass die Schlüssel des Hosts
im TPM bleiben, jede Nutzung beim Server auf dc1 sichtbar ist und eine Sperre sofort wirkt.

## 1. Agent (einmalig)

```bash
apt -y install git python3-cryptography tpm2-tools
useradd --system --create-home --home-dir /var/lib/keyleash --groups tss --shell /usr/sbin/nologin keyleash
git clone https://github.com/SchellerDigital/keyleash.git /opt/keyleash
install -m 755 /opt/keyleash/proxmox/keyleash-agent /usr/local/bin/keyleash-agent
mkdir -p /etc/keyleash      # keyleash.env und server.pem (Server-Zertifikat, Fingerabdruck auf dc1 prüfen)
keyleash-agent enroll       # dc1: keyleash-admin enroll-approve HOST FINGERABDRUCK, dann erneut enroll
install -m 644 /opt/keyleash/proxmox/keyleash-agent.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now keyleash-agent
```

`/etc/keyleash/keyleash.env`:

```
KEYLEASH_SERVER=https://dc1.kldemolab.intra:8743
KEYLEASH_SERVER_CA=/etc/keyleash/server.pem
KEYLEASH_HOST_ID=pve
KEYLEASH_STATE=/var/lib/keyleash/state
KEYLEASH_TPM=hw
KEYLEASH_ENROLL_TOKEN=$TOKEN_VON_DC1
```

## 2. VM-Disks nur mit keyleash: verschlüsselter ZFS-Bereich

Der Rohschlüssel eines verschlüsselten ZFS-Bereichs liegt **versiegelt im TPM**, mit derselben Policy wie
der Maschinenschlüssel: Entsiegeln geht nur mit gültigem Ticket vom Server. Beim Start holt
`keyleash-zfs-unlock` ein frisches Ticket (`unseal --fresh`) – ist der Host gesperrt, bleibt der Bereich
zu und die VMs darauf starten nicht. Die Platte allein (oder eine Kopie davon) ist ohne dieses TPM wertlos.

```bash
cd /opt/keyleash && git pull
install -m 755 proxmox/keyleash-agent /usr/local/bin/keyleash-agent
install -m 755 proxmox/keyleash-zfs-unlock /usr/local/sbin/keyleash-zfs-unlock
install -m 644 proxmox/keyleash-zfs-unlock.service /etc/systemd/system/

# Schlüssel im TPM erzeugen; Notfallkopie EINMAL ausgeben (offline aufbewahren, dann hier löschen)
(umask 077; keyleash-agent seal kl-vm --random 32 --print > /root/kl-vm.recovery)
# Bereich anlegen – der Schlüssel geht direkt vom TPM an ZFS, nie über den Bildschirm
keyleash-agent unseal kl-vm --fresh | zfs create -o encryption=aes-256-gcm -o keyformat=raw \
    -o keylocation=prompt rpool/kl-vm
pvesm add zfspool kl-secure --pool rpool/kl-vm --content images,rootdir --sparse 1
systemctl daemon-reload && systemctl enable keyleash-zfs-unlock
```

VMs, deren Disks auf dem Speicher `kl-secure` liegen, sind damit an keyleash gebunden.

| Lage | Ergebnis |
| --- | --- |
| Normaler Start | Ticket → Schlüssel → Bereich offen → VMs starten |
| Host auf dc1 gesperrt | `system_gesperrt` → Bereich bleibt zu, VMs auf kl-secure starten nicht |
| Boot-Zustand verändert (Secure Boot aus, anderes Boot-Medium) | `pcr_abweichung_manipulation` → zu |
| Platte ausgebaut / Kopie | ohne dieses TPM kein Schlüssel |
| dc1 nicht erreichbar | bis zu 30 Versuche (5 min), danach zu |

Jedes Entsiegeln wird gezählt und mit der nächsten Erneuerung an den Server gemeldet
(`signaturzwecke: {"unseal:kl-vm": …}` im Ereignis `ticket_erteilt`).

**Grenzen:** Ein laufender, entsperrter Host behält den Schlüssel im Kernel – eine Sperre wirkt beim
nächsten Entsperren (Neustart, `zfs unload-key`), nicht auf laufende VMs. Ein Ticket gilt bis zu seiner
Laufzeit und höchstens `KEYLEASH_MAX_RESETS` Neustarts; `--fresh` fragt trotzdem jedes Mal den Server
(außer ein Ticket ist jünger als 10 s). Die Notfallkopie ist der Weg zurück, wenn TPM oder Mainboard
ausfallen – ohne sie sind die Daten dann verloren.

Vorführen ohne Neustart:

```bash
qm shutdown VMID; zfs unload-key -r rpool/kl-vm       # (vorher Container stoppen / unmount)
# dc1: keyleash-admin revoke pve
keyleash-zfs-unlock rpool/kl-vm kl-vm                  # → gesperrt
# dc1: keyleash-admin unrevoke pve
keyleash-zfs-unlock rpool/kl-vm kl-vm && qm start VMID # → entsperrt, VM startet
```

---

**English summary:** On Proxmox VE the Linux agent runs on the host with the real TPM as the service
account `keyleash`. A raw ZFS encryption key is sealed in the TPM under the machine-key policy and can only
be unsealed with a valid ticket; `keyleash-zfs-unlock` (systemd, before `pve-guests`) requests a fresh
ticket at boot, so a revoked host, a changed boot state or a removed disk keeps the `kl-secure` storage
locked. A running host keeps the key in memory; revocation takes effect at the next unlock. Keep the
one-time recovery copy offline.

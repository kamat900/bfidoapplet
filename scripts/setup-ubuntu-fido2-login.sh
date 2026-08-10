#!/usr/bin/env bash
#
# setup-ubuntu-fido2-login.sh — cai dat dang nhap Ubuntu bang khoa FIDO2 van tay (BMC S-USB AIO)
#
# Chay MOT file la xong: cai goi, ghi danh khoa, cau hinh PAM, tu kiem tra truoc khi ap dung cho man
# hinh dang nhap. pam_u2f duoc khai bao "sufficient" va lap lai N lan (mac dinh 2) vi PAM khong tu retry
# nhu hop thoai cua trinh duyet — khong co retry thi phai cham van tay tuc thi moi kip.
#
#   ./setup-ubuntu-fido2-login.sh              # cai dat (ghi de khoa cu cua user nay)
#   ./setup-ubuntu-fido2-login.sh --add        # them mot khoa nua (vi du thiet bi du phong)
#   ./setup-ubuntu-fido2-login.sh --retries 3  # so lan PAM thu lai van tay
#   ./setup-ubuntu-fido2-login.sh --uninstall  # go cau hinh, tra lai nhu cu
#
# YEU CAU TRUOC: thiet bi da duoc dat ma PIN va ghi danh van tay (qua Chrome:
#   chrome://settings/securityKeys). Script nay chi lo phan Ubuntu.
#
set -euo pipefail

U2F_KEYS=/etc/u2f_keys
GDM_PAM=/etc/pam.d/gdm-password
TEST_PAM=/etc/pam.d/u2ftest
PAM_OPTS="cue userverification=1"
STAMP=$(date +%Y%m%d-%H%M%S)
RETRIES=2
MODE=install

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
grn()  { printf '\033[32m%s\033[0m\n' "$*"; }
ylw()  { printf '\033[33m%s\033[0m\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }
die()  { red "LOI: $*"; exit 1; }
step() { echo; bold "==> $*"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --add)       MODE=add;       shift ;;
        --uninstall) MODE=uninstall; shift ;;
        --retries)   RETRIES="${2:?--retries can mot so}"; shift 2 ;;
        -h|--help)   sed -n '2,20p' "$0"; exit 0 ;;
        *)           die "Tham so khong hieu: $1 (dung --help)" ;;
    esac
done

[[ $EUID -ne 0 ]] || die "Dung chay bang sudo/root. Chay bang chinh user cua anh; script tu goi sudo khi can."
[[ "$RETRIES" =~ ^[1-9]$ ]] || die "--retries phai tu 1 den 9"
TARGET_USER=$(id -un)

# ------------------------------------------------------------------ helpers
backup() {  # backup <file>  -> in ra duong dan ban luu
    local f=$1
    [[ -e $f ]] || return 0
    sudo cp -a "$f" "$f.bak-$STAMP"
    echo "$f.bak-$STAMP"
}

pam_block() {  # sinh N dong pam_u2f
    local i
    for ((i = 0; i < RETRIES; i++)); do
        printf 'auth\tsufficient\tpam_u2f.so %s authfile=%s\n' "$PAM_OPTS" "$U2F_KEYS"
    done
}

write_pam() {  # write_pam <file>  — bo dong pam_u2f cu, chen khoi moi truoc @include common-auth
    local file=$1 tmp
    tmp=$(mktemp)
    pam_block > "$tmp.block"
    if ! grep -qE '^@include[[:space:]]+common-auth' "$file"; then
        rm -f "$tmp" "$tmp.block"
        die "$file khong co dong '@include common-auth' — script khong doan duoc cho chen. Sua tay giup em."
    fi
    awk -v blockfile="$tmp.block" '
        /pam_u2f\.so/ { next }                                   # bo cau hinh cu (idempotent)
        /^@include[[:space:]]+common-auth/ && !ins {
            while ((getline line < blockfile) > 0) print line
            ins = 1
        }
        { print }
    ' "$file" > "$tmp"
    sudo install -m 0644 -o root -g root "$tmp" "$file"
    rm -f "$tmp" "$tmp.block"
}

# ------------------------------------------------------------------ uninstall
if [[ $MODE == uninstall ]]; then
    step "Go cau hinh FIDO2 khoi PAM"
    b=$(backup "$GDM_PAM"); [[ -n ${b:-} ]] && echo "Da luu: $b"
    sudo sed -i '/pam_u2f\.so/d' "$GDM_PAM"
    sudo rm -f "$TEST_PAM"
    grn "Xong. Dang nhap tro lai bang mat khau."
    ylw "File $U2F_KEYS van con (xoa neu muon): sudo rm $U2F_KEYS"
    exit 0
fi

# ------------------------------------------------------------------ 1. goi phu thuoc
step "1/6  Cai goi can thiet"
need=()
for p in libpam-u2f pamu2fcfg fido2-tools pamtester; do
    dpkg -s "$p" >/dev/null 2>&1 || need+=("$p")
done
if ((${#need[@]})); then
    echo "Se cai: ${need[*]}"
    sudo apt-get update -qq
    sudo apt-get install -y "${need[@]}"
else
    echo "Da co du."
fi

# ------------------------------------------------------------------ 2. thiet bi
step "2/6  Kiem tra thiet bi FIDO2"
mapfile -t devs < <(fido2-token -L 2>/dev/null | cut -d: -f1)
((${#devs[@]})) || die "Khong thay thiet bi FIDO2 nao. Cam thiet bi vao roi chay lai."
DEV=${devs[0]}
echo "Thiet bi: $DEV"
info=$(fido2-token -I "$DEV" 2>/dev/null || true)
echo "$info" | grep -iE 'aaguid|version strings' || true
if ! grep -q 'clientPin' <<<"$info"; then
    ylw "Khong doc duoc trang thai PIN — bo qua kiem tra."
elif grep -qE '^ *clientPin: *false' <<<"$info" 2>/dev/null; then
    die "Thiet bi CHUA dat ma PIN. Vao Chrome -> chrome://settings/securityKeys de dat PIN va ghi danh van tay truoc."
fi

# ------------------------------------------------------------------ 3. ghi danh
step "3/6  Ghi danh khoa cho user '$TARGET_USER'"
bold "  >>> CHAM VAN TAY khi thiet bi nhap nhay <<<"
tmpkeys=$(mktemp); trap 'rm -f "$tmpkeys"' EXIT
if [[ $MODE == add && -s $U2F_KEYS ]]; then
    sudo cat "$U2F_KEYS" > "$tmpkeys"
    pamu2fcfg --user-verification -n >> "$tmpkeys" \
        || die "Ghi danh that bai. Thu lai; neu bao INVALID_SIG hay RX_NOT_CBOR thi thiet bi/firmware co van de."
else
    pamu2fcfg --user-verification -u "$TARGET_USER" > "$tmpkeys" \
        || die "Ghi danh that bai. Thu lai; kiem tra da dat PIN + van tay tren thiet bi chua."
fi
[[ -s $tmpkeys ]] || die "Khong nhan duoc du lieu khoa."
b=$(backup "$U2F_KEYS"); [[ -n ${b:-} ]] && echo "Da luu ban cu: $b"
sudo install -m 0644 -o root -g root "$tmpkeys" "$U2F_KEYS"
grn "Da ghi $U2F_KEYS ($(wc -l < "$tmpkeys") dong)."

# ------------------------------------------------------------------ 4. cau hinh thu
step "4/6  Tao cau hinh thu nghiem ($TEST_PAM) — $RETRIES lan thu"
{ pam_block; printf 'auth\trequired\tpam_deny.so\n'; } | sudo tee "$TEST_PAM" >/dev/null
sudo chmod 0644 "$TEST_PAM"
cat "$TEST_PAM"

# ------------------------------------------------------------------ 5. tu kiem tra
step "5/6  Tu kiem tra bang pamtester (BAT BUOC dat truoc khi dung cho man dang nhap)"
bold "  >>> Doi vai giay roi hay CHAM VAN TAY — de kiem tra ca truong hop cham tre <<<"
if pamtester "${TEST_PAM##*/}" "$TARGET_USER" authenticate; then
    grn "PASS — van tay xac thuc duoc, ke ca khi cham tre."
else
    red "FAIL — chua ap dung gi cho man hinh dang nhap (he thong van an toan)."
    echo "Chan doan:"
    echo "  sudo sed -i 's|pam_u2f.so |pam_u2f.so debug debug_file=/tmp/pamu2f.log |' $TEST_PAM"
    echo "  : > /tmp/pamu2f.log; pamtester u2ftest $TARGET_USER authenticate; cat /tmp/pamu2f.log"
    exit 1
fi

# ------------------------------------------------------------------ 6. ap dung
step "6/6  Ap dung cho man hinh dang nhap ($GDM_PAM)"
ylw "GIU NGUYEN mot cua so terminal nay dang mo cho toi khi test xong."
b=$(backup "$GDM_PAM"); echo "Da luu: $b"
write_pam "$GDM_PAM"
grep -n 'pam_u2f\|common-auth' "$GDM_PAM"

echo
grn "================ HOAN TAT ================"
cat <<EOF
Cach dung: o man hinh dang nhap, cham van tay (co $RETRIES lan thu). Khong muon dung van tay
thi cu doi qua roi nhap mat khau nhu binh thuong.

An toan: pam_u2f la 'sufficient' — neu van tay hong thi mat khau VAN dang nhap duoc.

Test ngay (dung Ctrl+Alt+F2 hoac khoa man hinh), VAN GIU terminal nay mo.

Khoi phuc neu co van de:
  sudo cp $b $GDM_PAM
Hoac:
  $0 --uninstall

Them thiet bi du phong:
  $0 --add
EOF

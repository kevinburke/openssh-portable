# Placed in the public domain.

tid="post-quantum algorithm defaults"

dir=$(mktemp -d "$OBJ/pq-defaults.XXXXXXXX") || fatal "create test directory"
host=$dir/host
userkey=$dir/user
ca=$dir/ca

$SSHKEYGEN -A -f "$dir/missing" > "$dir/keygen.log" 2>&1 &&
    fatal "keygen reported success without writing host keys"

for key in "$host" "$userkey" "$ca"; do
	$SSHKEYGEN -q -N '' -f "$key" || fatal "generate default key"
	read type rest < "$key.pub" || fatal "read generated key"
	[ "$type" = ssh-mldsa44-ed25519 ] || fatal "unexpected key type $type"
done

grep -vi '^[[:space:]]*IdentityFile ' "$OBJ/ssh_proxy" > "$dir/client" ||
    fatal "prepare client configuration"
echo "IdentitiesOnly yes" >> "$dir/client" || fatal "configure client"
grep -vi '^[[:space:]]*HostKey ' "$OBJ/sshd_proxy" > "$dir/server" ||
    fatal "prepare server configuration"
echo "HostKey $host" >> "$dir/server" || fatal "configure host key"
cp "$dir/server" "$OBJ/sshd_proxy" || fatal "configure server"
pin_host() {
	printf '%s ' "$1" > "$OBJ/known_hosts" &&
	    cat "$2.pub" >> "$OBJ/known_hosts" || fatal "pin host or CA"
}
pin_host localhost-with-alias "$host"
cp "$userkey.pub" "$OBJ/authorized_keys_$USER" || fatal "authorize user"

connect() {
	$SSH -F "$dir/client" -i "$userkey" "$@" somehost true
}

# Check the complete default proposals, including host-based authentication.
$SSH -G -F /dev/null somehost > "$dir/client.defaults" || fatal "dump client defaults"
$SSHD -T -f "$dir/server" > "$dir/server.defaults" || fatal "dump server defaults"
for side in client server; do
	awk '
	{ $1 = tolower($1) }
	$1 == "requiredrsasize" { seen++; if ($2 != 3072) exit 1 }
	$1 == "kexalgorithms" {
		seen++
		if ($2 !~ /^mlkem768x25519-sha256(,mlkem768nistp256-sha256)?$/)
			exit 1
	}
	$1 ~ /^(hostkeyalgorithms|hostbasedacceptedalgorithms|pubkeyacceptedalgorithms|casignaturealgorithms)$/ {
		seen++
		if ($2 !~ /^ssh-mldsa44-ed25519($|,|-cert,)/) exit 1
		n = split($2, a, ",")
		for (i = 1; i <= n; i++) {
			if ($1 != "casignaturealgorithms")
				sub(/-cert(-v01@openssh.com)?$/, "", a[i])
			sub(/@openssh.com$/, "", a[i])
			if (a[i] !~ /^(ssh-mldsa44-ed25519|ssh-mldsa87-p384|ecdsa-sha2-nistp384|(webauthn-)?sk-ecdsa-sha2-nistp384|rsa-sha2-(256|512))$/)
				exit 1
		}
	}
	END { if (seen != 6) exit 1 }
	' "$dir/$side.defaults" || fatal "unexpected $side defaults"
done

connect || fatal "default host and user keys"
grep -q 'kex: algorithm: mlkem768x25519-sha256[[:space:]]*$' "$TEST_SSH_LOGFILE" ||
    fail "default ML-KEM exchange"
grep -q 'kex: host key algorithm: ssh-mldsa44-ed25519[[:space:]]*$' "$TEST_SSH_LOGFILE" ||
    fail "default composite host key"

connect -oKexAlgorithms=curve25519-sha256 && fail "server accepted X25519 alone"
echo 'KexAlgorithms curve25519-sha256' >> "$OBJ/sshd_proxy"
connect && fail "client accepted X25519 alone"
cp "$dir/server" "$OBJ/sshd_proxy" || fatal "restore server"

# A known or authorized Ed25519 key still requires a permitted algorithm.
cp "$OBJ/ssh-ed25519.pub" "$OBJ/authorized_keys_$USER" || fatal "authorize Ed25519"
connect -i "$OBJ/ssh-ed25519" -oPubkeyAcceptedAlgorithms=ssh-ed25519 &&
    fail "server accepted a standalone Ed25519 user key"
echo 'PubkeyAcceptedAlgorithms ssh-ed25519' >> "$OBJ/sshd_proxy"
connect -i "$OBJ/ssh-ed25519" && fail "client offered a standalone Ed25519 user key"
connect -i "$OBJ/ssh-ed25519" -oPubkeyAcceptedAlgorithms=ssh-ed25519 ||
    fatal "Ed25519 user key control"
cp "$userkey.pub" "$OBJ/authorized_keys_$USER" || fatal "restore user key"

echo "HostKey $OBJ/ssh-ed25519" >> "$dir/server"
cp "$dir/server" "$OBJ/sshd_proxy" || fatal "restore server"
pin_host localhost-with-alias "$OBJ/ssh-ed25519"
connect -oHostKeyAlgorithms=ssh-ed25519 && fail "server offered Ed25519 host key"
echo 'HostKeyAlgorithms ssh-ed25519' >> "$OBJ/sshd_proxy"
connect && fail "client accepted Ed25519 host key"
connect -oHostKeyAlgorithms=ssh-ed25519 || fatal "Ed25519 host key control"
cp "$dir/server" "$OBJ/sshd_proxy" || fatal "restore server"
pin_host localhost-with-alias "$host"

# Trust only the CA. An untrusted certificate cannot fall back to a raw key.
echo "TrustedUserCAKeys $dir/trusted" >> "$OBJ/sshd_proxy"
: > "$OBJ/authorized_keys_$USER"
check_ca() {
	signer=$1
	cp "$signer.pub" "$dir/trusted" || fatal "install user CA"
	$SSHKEYGEN -q -s "$signer" -I test -n "$USER" "$userkey.pub" ||
	    fatal "issue user certificate"
}
check_ca "$ca"
connect || fatal "composite user and CA"
check_ca "$OBJ/ssh-ed25519"
connect && fail "accepted user certificate signed by Ed25519"
case " $SSH_KEYTYPES " in
*ssh-rsa*)
	$SSHKEYGEN -q -t rsa -b 2048 -N '' -f "$dir/small" || fatal "make RSA CA"
	check_ca "$dir/small"
	# The server must enforce its own minimum, independently of the client.
	connect -oRequiredRSASize=1024 && fail "accepted 2048-bit RSA user CA"
	check_ca "$OBJ/ssh-rsa"
	connect || fatal "RSA-3072 user CA"
	;;
esac

check_ca "$ca"
echo "HostCertificate $host-cert.pub" >> "$OBJ/sshd_proxy"
set -- "$ca" "$OBJ/ssh-ed25519"
if [ -f "$dir/small" ]; then
	# Allow sshd to load the small CA so the client must reject it.
	echo 'RequiredRSASize 1024' >> "$OBJ/sshd_proxy"
	set -- "$@" "$dir/small" "$OBJ/ssh-rsa"
fi
for signer do
	$SSHKEYGEN -q -s "$signer" -I test -h -n localhost-with-alias "$host.pub" ||
	    fatal "issue host certificate"
	pin_host '@cert-authority localhost-with-alias' "$signer"
	case "$signer" in
	"$ca"|"$OBJ/ssh-rsa")
		connect || fatal "rejected host certificate from $signer" ;;
	*)
		connect && fail "accepted host certificate from $signer" ;;
	esac
done
rm -rf "$dir"

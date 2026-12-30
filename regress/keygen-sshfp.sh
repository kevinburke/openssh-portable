#	$OpenBSD: keygen-sshfp.sh,v 1.4 2026/12/27 08:58:14 markus Exp $
#	Placed in the Public Domain.

tid="keygen-sshfp"

trace "keygen fingerprints"
for args in "-O unsupported" "-O hashalg=sha512"; do
	if ${SSHKEYGEN} -r test $args -f "${SRC}/ed25519_openssh.pub" \
	    > "$OBJ/sshfp.out" 2>/dev/null; then
		fail "unexpected SSHFP success for $args"
	fi
	[ ! -s "$OBJ/sshfp.out" ] || fail "unexpected SSHFP output for $args"
done
# Check the algorithm number and SHA-256 of each composite key blob.
for key in $SSH_KEYTYPES; do
	case "$key" in
	ssh-mldsa44-ed25519)
		file=mldsa44_ed25519_1.pub
		exp="7 2 3f0742391965e1f735559baa03444dde4d0c2d2d7a1bbbdcd0a7df441cc8887c"
		;;
	ssh-mldsa87-p384)
		file=mldsa87_p384_1.pub
		exp="8 2 3116775b6c66cab40238bed9138498503b2ed4e994a91cf7fa774e63a6484de4"
		;;
	*) continue ;;
	esac
	fp=$(${SSHKEYGEN} -Ohashalg=sha256 -r test \
	    -f "${SRC}/unittests/sshkey/testdata/$file") ||
	    fail "SSHFP generation failed for $key"
	[ "$fp" = "test IN SSHFP $exp" ] || fail "incorrect SSHFP for $key"
done

fp=`${SSHKEYGEN} -r test -f ${SRC}/ed25519_openssh.pub | \
    awk '$5=="1"{print $6}'`
if [ "$fp" != "8a8647a7567e202ce317e62606c799c53d4c121f" ]; then
	fail "keygen fingerprint sha1"
fi
fp=`${SSHKEYGEN} -r test -f ${SRC}/ed25519_openssh.pub | \
    awk '$5=="2"{print $6}'`
if [ "$fp" != \
    "54a506fb849aafb9f229cf78a94436c281efcb4ae67c8a430e8c06afcb5ee18f" ]; then
	fail "keygen fingerprint sha256"
fi

# Expect two lines of output without an explicit algorithm
fp=`${SSHKEYGEN} -r test -f ${SRC}/ed25519_openssh.pub | wc -l`
if [ $(($fp + 0)) -ne 2 ] ; then
	fail "incorrect number of SSHFP records $fp (expected 2)"
fi

# Test explicit algorithm selection
exp="test IN SSHFP 4 1 8a8647a7567e202ce317e62606c799c53d4c121f"
fp=`${SSHKEYGEN} -Ohashalg=sha1 -r test -f ${SRC}/ed25519_openssh.pub`
if [ "x$exp" != "x$fp" ] ; then
	fail "incorrect SHA1 SSHFP output"
fi

exp="test IN SSHFP 4 2 54a506fb849aafb9f229cf78a94436c281efcb4ae67c8a430e8c06afcb5ee18f"
fp=`${SSHKEYGEN} -Ohashalg=sha256 -r test -f ${SRC}/ed25519_openssh.pub`
if [ "x$exp" != "x$fp" ] ; then
	fail "incorrect SHA256 SSHFP output"
fi

if ${SSH} -Q key-plain | grep ssh-rsa >/dev/null; then
	fp=`${SSHKEYGEN} -r test -f ${SRC}/rsa_openssh.pub | awk '$5=="1"{print $6}'`
	if [ "$fp" != "07f2aeedccd31a2a1c2a96435f61ba5bf72e757c" ]; then
		fail "keygen fingerprint sha1"
	fi
	fp=`${SSHKEYGEN} -r test -f ${SRC}/rsa_openssh.pub | awk '$5=="2"{print $6}'`
	if [ "$fp" != \
	    "9cc570336e0711af262f562527d1b5430219f0c58d86e40470d24464fc2e5055" ]; then
		fail "keygen fingerprint sha256"
	fi
fi


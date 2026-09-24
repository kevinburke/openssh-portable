/* $OpenBSD: version.h,v 1.112 2026/12/28 12:28:09 djm Exp $ */

#define SSH_VERSION	"OpenSSH_10.7"

#define SSH_PORTABLE	"p2"
#define SSH_RELEASE_BASE	SSH_VERSION SSH_PORTABLE
/*
 * Keep the base OpenSSH release string stable for compatibility matching and
 * peer heuristics. Expose the Rust backend release separately for version
 * reporting and the default banner addendum.
 */
#define SSH_VERSION_ADDENDUM	"rust-crypto-v0.1.9"
#define SSH_RELEASE	SSH_RELEASE_BASE " " SSH_VERSION_ADDENDUM

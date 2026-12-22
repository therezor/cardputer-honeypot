fn main() {
    // Changed for cardputer-honeypot: upstream says "SSH-2.0-Sunset-VERSION",
    // which would tell a stranger the server is a decoy.
    println!("cargo::rustc-env=SUNSET_SSH_IDENT=SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3");
}

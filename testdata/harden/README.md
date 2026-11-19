A fake host root for `warden harden plan --root testdata/harden` (F1). The
sshd config sets PasswordAuthentication and X11Forwarding, an earlier drop-in
sets MaxAuthTries (so warden's fix for it is overridden), and /proc reports
kernel.randomize_va_space = 0.

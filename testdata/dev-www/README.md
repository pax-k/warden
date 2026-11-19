A tiny site for the dev scan (make dev-config copies it to tmp/dev/www).
shell.php.txt is an inert test webshell: the one-line string the scan
tests in internal/scan use. It is stored as .txt so nothing serves or runs
it, and installed as uploads/shell.php for warden-webshells to find.

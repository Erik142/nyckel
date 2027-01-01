# Requirements index

- `../REQS.md` - Supply SSH passwords from the OS secret store or 1Password, selected and bound by host (v0.1 to v0.3, the main specification).
- `shell-setup.md` - Print shell setup code (`nyckel --eval fish|bash|zsh`) so that ssh, scp, sftp, rsync and git use nyckel (revision 3.3).
- `rename-nyckel.md` - Rename the project from ssh-pass to nyckel, with `nyckel migrate` for stored entries and a fallback for the old config file (revision 3.4).
- `fill.md` - Pick a stored password and type it into a tmux pane (`nyckel fill --pane <pane_id>`), with optional descriptions in `[[entry]]` (revision 3.5).
- `pick-unmatched.md` - Pick a stored password at the prompt of a host without a rule (`unmatched = "pick"`), and remove the `default` entry (revision 3.6).

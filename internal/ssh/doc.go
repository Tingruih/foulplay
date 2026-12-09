// Package ssh reaches a jailbroken iOS device over the system OpenSSH
// client: it loads foulplay's device configuration, turns it into ssh
// arguments, runs commands and moves small files.
//
// The configuration lives in ~/.foulplay/config.yaml and has two settings:
//
//	ssh_alias: ipad      # the ssh_config Host to connect to
//	ssh_config: |        # optional ssh_config(5) text
//	  Host ipad
//	    HostName 127.0.0.1
//	    ...
//
// That gives three ways to connect:
//
//   - no file, or no settings: ssh -p 2222 root@127.0.0.1 (a USB tunnel such
//     as `iproxy 2222 22` must already be listening);
//   - ssh_alias only: ssh <alias>, with ~/.ssh/config used as-is;
//   - ssh_alias and ssh_config: ssh -F <file> <alias>, where <file> is a
//     private temporary copy of ssh_config. ssh then reads neither
//     ~/.ssh/config nor /etc/ssh/ssh_config unless the text Includes them.
//
// foulplay adds one ssh option in every mode, -o BatchMode=yes, so that ssh
// never prompts on the terminal; everything else about the connection
// (keys, host keys, proxies, keep-alives) belongs to ssh_config. What
// foulplay controls is outside ssh: a per-attempt timeout, retrying exit
// status 255 (the usbmux tunnel resetting a new connection) unless ssh's
// error says retrying cannot help (a refused login, an unknown or changed
// host key), and splitting writes into 64 KiB pieces (the tunnel wedges on
// single transfers around 128 KiB).
//
// Passwords and key passphrases are not supported anywhere: authentication
// is a key without a passphrase or one loaded in an agent, and the device's
// host key must already be in known_hosts (connect once by hand to accept
// it).
package ssh

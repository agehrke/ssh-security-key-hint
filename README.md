# ssh-security-key-hint

Stops Windows 11 from asking whether your SSH key is on a phone or a security key.

When you log in with an `ed25519-sk` or `ecdsa-sk` key, Windows can ask you to choose between "iPhone,
iPad, or Android device" and "Security key" first. This small DLL plugs into OpenSSH and tells Windows
that you want to use a security key, so you go straight to the touch prompt.

You still touch the key for every login. The DLL only removes the extra question.

## Requirements

- x64 Windows 11 with version 8 or later of the Windows WebAuthn API. On older versions the DLL still
  signs, but Windows keeps asking. To see yours, run `tools\build.cmd` and then
  `tools\bin\chooser-probe.exe --version`.
- OpenSSH for Windows 9.5 or later. Check with `ssh -V`.
- An existing `ed25519-sk` or `ecdsa-sk` SSH key.

You don't need to install the Visual C++ Redistributable.

It has been tested on x64 Windows 11 with an `ed25519-sk` key on a YubiKey. `ecdsa-sk` keys, keys created
with `verify-required` and Windows 10 are untested. The build script doesn't support ARM64.

## Download or build

Download `SecurityKeyHint.dll` from the
[latest release](https://github.com/agehrke/ssh-security-key-hint/releases/latest). To check the
download, compare this with the hash in `SecurityKeyHint.dll.sha256`:

```powershell
Get-FileHash $HOME\Downloads\SecurityKeyHint.dll
```

To verify that it was built by GitHub from this repository, use the [GitHub CLI](https://cli.github.com):

```powershell
gh attestation verify $HOME\Downloads\SecurityKeyHint.dll --repo agehrke/ssh-security-key-hint
```

To build it yourself instead, you need Visual Studio or its Build Tools with the "Desktop development with
C++" workload. In PowerShell, from the repository folder:

```powershell
src\build.cmd
```

This creates `src\bin\SecurityKeyHint.dll`.

## Install

1. Copy the DLL to a folder that other users of the PC can't write to, such as your `.ssh` folder. In
   PowerShell, if you downloaded it:

   ```powershell
   Copy-Item $HOME\Downloads\SecurityKeyHint.dll $HOME\.ssh
   ```

   If you built it, copy `src\bin\SecurityKeyHint.dll` instead.

2. Try it once, without changing your configuration:

   ```powershell
   ssh -o IdentityAgent=none -o "SecurityKeyProvider='$HOME\.ssh\SecurityKeyHint.dll'" -i $HOME\.ssh\id_ed25519_sk user@host
   ```

3. If that works, add it to `%USERPROFILE%\.ssh\config`, with your own user name:

   ```
   Host *
       SecurityKeyProvider "C:/Users/you/.ssh/SecurityKeyHint.dll"
   ```

   Use a full path, because OpenSSH doesn't expand `~` here. To use the DLL for some servers only, put
   the line under their `Host` block instead.

To update, download or build the new version and copy it over the old one. To uninstall, remove the
line from your configuration and delete the DLL.

## Use it from WSL

The DLL also works with `ssh` in WSL. Install it on Windows as described above, then set `SSH_SK_HELPER` as described in [YubiKey docs on SSH and FIDO2 in WSL2](https://developers.yubico.com/SSH/Securing_SSH_and_git_with_FIDO2_on_WSL2.html):

1. Make WSL use the security key helper from Windows, for example in `~/.bashrc`:

   ```bash
   export SSH_SK_HELPER=/mnt/c/Windows/System32/OpenSSH/ssh-sk-helper.exe
   ```

2. Add the DLL to `~/.ssh/config` in WSL. Use its Windows path, because the helper is a Windows program:

   ```
   Host *
       SecurityKeyProvider "C:/Users/you/.ssh/SecurityKeyHint.dll"
   ```

## If Windows still asks

- **The key is loaded in Windows' `ssh-agent`.** The agent ignores this setting. Remove the key with
  `ssh-add -d <key file>`, or add `IdentityAgent none` to your SSH configuration.
- **Git uses a different `ssh`.** Git for Windows can come with its own. Point it to the Windows one:

  ```powershell
  git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
  ```

- **Your Windows version doesn't support the hint.** See [Requirements](#requirements).

## Limitations

- It can't create keys. Use `ssh-keygen` as usual, which doesn't read your SSH configuration and so
  doesn't use this DLL.
- Windows still asks when Git signs commits with your SSH key, because Git uses `ssh-keygen` for that.
  Setting the environment variable `SSH_SK_PROVIDER` to the full path of the DLL should help, if Git uses
  the `ssh-keygen` that comes with Windows. This is untested. Unset the variable before you create a new
  security key SSH key.
- It isn't meant for SSH keys stored on a phone or in Windows Hello, because it steers Windows away from
  them.

## Security

- The DLL runs inside the OpenSSH process that signs your logins, so only install a copy you trust. The
  code is short and uses no third-party libraries, only header files from OpenSSH and Microsoft: see
  [`src`](src).
- The DLL uses the C runtime that comes with Windows (the Universal CRT), so Windows Update keeps that
  part patched. A small part of Microsoft's compiler runtime is built into the DLL.
- It never sees your private key, which stays on the security key. Windows asks for the PIN if one is
  needed.
- Keep the DLL in a folder that other users of the PC can't write to, so they can't replace it. Folders
  created directly under `C:\` are usually not safe in this way.
- The DLL isn't code-signed, so some PCs may block or flag it.

## How it works

OpenSSH can load a security key provider, a DLL with the functions in
[`sk-api.h`](https://github.com/openssh/openssh-portable/blob/master/sk-api.h). This one passes the
signing request to Windows' own
[`webauthn.dll`](https://github.com/microsoft/webauthn/blob/master/webauthn.h) with the hint
`security-key`. OpenSSH's built-in provider doesn't send a hint, which is why Windows asks.

To see the difference yourself, run `tools\build.cmd` and then `tools\bin\chooser-probe.exe`. It
shows the Windows dialog for several kinds of request, creates no keys and signs nothing real.

If OpenSSH starts sending the hint itself, you won't need this project. The problem is tracked in
[Win32-OpenSSH #2160](https://github.com/PowerShell/Win32-OpenSSH/issues/2160).

## Alternative

If you also want to skip the question in browsers and other apps, try
[AuthenticatorChooser](https://github.com/Aldaviva/AuthenticatorChooser). It runs in the background and
selects "Security key" for you.


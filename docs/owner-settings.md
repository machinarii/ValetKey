# Owner settings

Sign in on a [paired approver device](route-approval.md#pair-once) and select **Settings** in the top bar, or open `/entry/settings` on the broker. Updating the front, entry service and approval worker together enables this page. Existing pairings carry over. The worker creates the settings table on startup.

## Session and time zone

Choose **After inactivity**, **Timeout action** and **Time zone**, then select **Save preferences**. Each paired machine has its own preferences. The defaults are 10 minutes of inactivity, **Log out** and UTC.

- Choose 1, 5, 10, 15 or 30 minutes. The countdown starts after verification. Opening or refreshing a console page or submitting a form restarts it across open tabs in the same browser session. Reading, typing without submitting, background requests and agent activity leave it running. Save or submit long forms before the deadline.
- Shorter timeouts apply immediately. Longer timeouts take effect at the next sign-in. Existing device preferences are preserved. Navigation leaves request deadlines and grant lifetimes unchanged.
- **Lock** asks you to sign in again and returns you to the previous page. **Log out** starts you at Home after sign-in. Both end authorization at the deadline and discard unsent form contents. The broker enforces expiry even if scripts are disabled. Automatic screen clearing and navigation require JavaScript. Close the page before leaving a shared screen.
- Choose a region and city such as **America/Los Angeles**. The broker uses its system time-zone data, including daylight saving changes. This changes displayed timestamps only. Grant deadlines, authenticator clocks, audit storage and the host time zone stay unchanged. Install `tzdata` on the broker if regions are missing.

## Opening an approval from another app

Open the original approval link in your regular browser on the paired device.
An in-app browser may keep a separate session. Use the same browser to sign in
and review the request.

After verification, ValetKey checks for the session cookie. If the first redirect
omits it, ValetKey retries once without sending your code again. If you see
**Session unavailable**, allow cookies for ValetKey and open the original link
in your regular browser. A tab whose timer fired while your session was still
active offers **Continue**. The timer check itself does not extend access.

## Change password

Enter the current ValetKey password, a new password of 15–256 characters, and its confirmation. Select **Change password**. All paired devices use the new password immediately. The worker invalidates active sessions and pending sign-ins. An already rendered page on another device can remain visible until its timer expires. Forgotten password? Use [broker console recovery](route-approval.md#owner-sign-in).

The password authenticates the ValetKey owner. ValetKey stores a salted verifier and generates a fresh salt on each change. Vaultwarden manages its own master password and encryption keys. Never enter a vault password here.

## Two-step login

Each login begins with the shared password on a paired, authorized device. Complete the second step within two minutes. The following settings apply only to that device. Confirm management actions with the current password.

- **Authenticator app** remains available. To replace it, select **Set up replacement**, scan the QR on the paired device and confirm a new code. The previous authenticator works until confirmation. Confirmation ends the old pairing and resets this device’s preferences, recorded first login, recovery code and passkey registration. Wait for the next code before signing in.
- **Recovery code** shows a new single-use code once. Save it offline before leaving the page. Generating another invalidates the previous one. After the password, select **Use a recovery code** if you lose the authenticator. This leaves two-step login enabled. Set up a replacement authenticator if needed and create a fresh backup. The worker keeps only a digest.
- **Passkey** registers one passkey for this device. Select **Set up passkey**, then **Create passkey** and follow your browser’s prompt. At sign-in choose **Use a passkey** after the password. Removing the registration in Settings leaves any copy in your passkey manager under your control. A synced key alone grants no access on another machine.

### Enable passkeys on the broker

On Debian 13, the optional verifier uses [Debian’s python3-fido2 package](https://packages.debian.org/trixie/python3-fido2). Use the broker console. Restarting the worker ends open owner sessions.

```sh
sudo apt-get update
sudo apt-get install python3-fido2
sudo systemctl restart valetkey-broker-approval
```

Use a current HTTPS browser that supports WebAuthn JSON conversion. The origin must match `https://` plus the broker’s configured `tailnet_name` exactly. The worker requires user verification. If registration fails, check the broker host name, browser support and device screen lock. The authenticator and recovery code work independently of the optional library.

## Devices

The table lists up to 100 recently enrolled web sign-ins by paired machine, with the most recent browser family, status and first successful sign-in recorded since this feature was installed or the machine was paired again. Select a column heading to sort. One active session per machine is supported. A new sign-in replaces the previous browser session on that machine.

**Sign out other devices** ends their sessions and pending sign-ins. It leaves machine authorization intact. For a lost device, also remove it from the broker’s owner list and revoke its network access.

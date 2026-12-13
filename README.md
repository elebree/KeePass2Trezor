<p align="center"><img src="images/kp2t_logo.svg" alt="Keepass2Trezor" height="60"/></p>

<h1 align="center">KeePass2Trezor</h1>
<p align="center">Fewer clicks, more security.</p>

<p align="center">
  <a href="../../actions/workflows/build.yml"><img src="../../actions/workflows/build.yml/badge.svg?color=gray" alt="Build Status"/></a>
  <a href="../../releases/latest"><img src="https://img.shields.io/github/release/elebree/keepass2trezor" alt="Latest Release"/></a>
  <a href="../../releases/latest/download/keepass2trezor.zip"><img src="https://img.shields.io/github/downloads/elebree/keepass2trezor/total.svg" alt="Total Downloads"/></a>
</p>
<br/>

The **KeePass2Trezor** plugin for [KeePass 2.x](https://keepass.info/) leverages [Trezor's](https://trezor.io/) security design to encrypt your password database. The decryption key can only be accessed by physically pressing the confirmation button on the Trezor device.

It supports ```Trezor One```, ```Model T```, ```Safe 3``` and ```Safe 5``` on Windows and Linux.

> [!NOTE]
> ```Trezor Safe 7``` is **not supported yet**. It communicates exclusively over the Trezor Host Protocol (THP), which replaces the legacy wire protocol this plugin uses.
<img align="right" width="300" height="300" alt="Using Trezor Hardware Wallet as key provider for KeePass 2.x" src="images/kp2t_animation_new.gif">

## Features

- **Secure Encryption:** Your KeePass database is securely encrypted using your personal Trezor device.
- **Simple Unlock:** Unlock your password manager with a single click on your Trezor button.
- **Recovery Seed:** A Trezor restored from your recovery seed gives you access to your passwords again. The plugin uses the standard wallet, so no passphrase is involved.
- **Optional Master Password:** Can be used with or without a master password.
- **Per-Entry Protection:** Encrypt individual passwords with the Trezor, so that each use needs a press of its button. Works with any master key.
## How to Use

1. Download **KeePass2Trezor.dll** from the [latest release](../../releases).
2. Copy the DLL to the **Plugins** folder of your [KeePass 2.x](https://keepass.info/) installation.
3. Create a new database, selecting **Trezor Key Provider** in the **Key file/provider** field.
4. Follow the instructions in the dialog: enter the PIN if the Trezor asks for it, then confirm decryption of the key by pressing the button on the device.

### Linux Users

While the plugin works on Linux, additional steps are required:

1. **Configure udev rules:**
   - Follow the [udev rules configuration guide](https://trezor.io/learn/a/udev-rules) to establish communication with Trezor devices.

2. **Install `mono-devel` package:**
   - Ensure that the `mono-devel` package is installed, as the plugin relies on netstandard2.0, which is included with it.

3. **Check `libusb-1.0` installation:**
   - Verify the installation of `libusb-1.0-0`. If **KeePass2Trezor** still hangs with the message _"Connect your Trezor device"_ even with libusb installed, consider either creating a symlink [according to this instruction](https://github.com/LibUsbDotNet/LibUsbDotNet?tab=readme-ov-file#linux-users) or install `libusb-1.0-dev` package to address the issue.

4. **Reconnect the device:**
   - After completing the configuration steps, disconnect and then reconnect your Trezor device to ensure the changes take effect.

## Per-Entry Protection

The master key protects the database file. Once the database is unlocked, every password in it is readable in memory. Per-entry protection encrypts selected passwords with the Trezor as well: KeePass stores them encrypted even while the database is unlocked, and decrypts one only when you use it and confirm on the device. It works with any master key, not only with the Trezor Key Provider.

**Protect passwords**

- Right-click an entry and choose **Trezor > Protect Password**. No confirmation is needed on the device.
- Right-click a group and choose **Protect All Passwords with Trezor** to protect every entry in it and its subgroups.
- The password field then holds a placeholder such as `{TREZOR:AQ5V...}`. Passwords in the entry history are protected too.
- To see which entries are protected, turn on the **Trezor** column in **View > Configure Columns**. It shows a lock for each protected entry.

**Use them**

Copy, drag, auto-type and open URLs as usual. The Trezor shows the entry, for example _Unlock Example Mail for user jane.doe?_, and KeePass shows the same text. Check it, then confirm on the device. Titles are shown in Latin letters; when nothing readable is left, the device shows a short entry code like `#A1B2C3` instead, which KeePass shows too. Using the same password again in one action, such as an auto-type sequence with it twice, needs only one confirmation.

**Edit them**

- Type a new password in the entry dialog as usual. It is encrypted again when you click **OK**.
- Before the database is saved, any protected password that holds plain text is encrypted again, whatever changed it: a browser plugin, an import or a synchronization. If the Trezor is not connected, KeePass asks whether to **Retry**, **Save Anyway** (the passwords are saved unencrypted until the next save with the Trezor) or **Cancel Save**.
- **Trezor > Reveal Password...** shows a password after confirmation.
- **Trezor > Update Prompt on Device** encrypts a password again after you change the entry's title or user name, so the device shows the new ones.
- **Trezor > Remove Protection** decrypts the password back into the entry. It needs one confirmation per entry, and so does moving to a password manager without this plugin.

**Limitations**

- Only the password field is protected. User names, URLs, notes, other fields, attachments and TOTP secrets are not.
- Browser integrations and other plugins get an empty password for protected entries. Only KeePass's own commands can ask the Trezor.
- Auto-type of protected passwords is not supported on Linux yet; KeePass types nothing and shows a notice. Copy the password instead.
- While a database that uses the Trezor is unlocked, KeePass keeps a connection to the device open, so Trezor Suite and other applications probably cannot use it. Lock or close the database first.
- Other KeePass apps, and older versions of this plugin, show the placeholder instead of the password.
- KeePass features that look at the stored value, such as password quality and duplicate detection, see the placeholder.
- Only a Trezor with the same recovery seed can decrypt the passwords, using the standard wallet (no passphrase). A device restored from the seed works.

> [!WARNING]
> Protection applies from now on. Older backups and synchronized copies of the database still contain the plain-text passwords. To protect a password completely, change it after protecting it.

## Requirements

- **KeePass 2.35** or newer
- **.NET Framework 4.6.2** or higher
- **libusb-1.0** for Linux

## Security Considerations

> [!WARNING]
> If your device is lost or broken, you will need to purchase a new [Trezor](https://trezor.io/) or build a [PiTrezor](https://www.pitrezor.com) and initialize it using the saved seed phrase to regain access to the KeePass database.

> [!WARNING]
> Exporting the database in any format except _kdbx_ will cause loss of the Key ID and make decryption impossible. This is because other formats do not support public custom data (unencrypted) where the Key ID is stored.

## Technical Details

**KeePass2Trezor** is a _key provider plugin_ for the KeePass 2.x password manager. It derives the master key the way the discontinued Trezor Password Manager did, as described in [SLIP-0016](https://github.com/satoshilabs/slips/blob/master/slip-0016.md): the Trezor encrypts a fixed value with a key derived from its seed, and only after you confirm on the device. The text the device shows contains a random key ID, which is stored unencrypted in the database file.

Per-entry protection encrypts each password with its own random key (AES-256-CBC with HMAC-SHA256). The Trezor encrypts that key for the entry's prompt without asking, and decrypts it only after you confirm.

## Contribution

🌱 Contributions are welcome. If you have ideas, suggestions or bug reports, please open an issue or submit a pull request.

If you would like to support the project, you can donate to these wallets:

🪙 Bitcoin: ```bc1qrf697vnj424jqaam7fx0fygdl5gvflaxex9pph```  
💎 Ethereum: ```0x288CFF4732f098d55909d815D4487eD46B100CAE``` 

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

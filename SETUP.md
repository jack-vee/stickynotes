# Stickynotes: setup guide

Stickynotes is a private sticky-notes app that runs in your browser and can be installed like an app on any device. It supports Markdown text, nested tick lists and to-dos with due dates.

- **Your notes** live in a hidden app-only folder in **your own Google Drive**. They're encrypted on your device (AES-256-GCM) with a passphrase only you know.
- **The app itself** (these files) needs a web address to run from. Google Drive can't run web pages, so you need a free static host. GitHub Pages is described below.

Setup takes about 15 minutes, once.

---

## Step 1: Put the app online (GitHub Pages, free)

1. Sign in or create an account at https://github.com
2. Click **+ → New repository**. Name it `stickynotes` and set it to **Public**. Free Pages hosting needs a public repo. Only the app's code is public; your notes are never stored there. Click **Create repository**.
3. On the new repo page, click **uploading an existing file**. Drag in **everything inside** the `stickynotes` folder (including the `icons` folder), then click **Commit changes**.
4. Go to **Settings → Pages**. Under *Build and deployment*, choose **Deploy from a branch**, then branch **main** and folder **/ (root)**. Click **Save**.
5. After a minute or two, your app is at
   `https://YOUR-GITHUB-USERNAME.github.io/stickynotes/`

*Alternatives:* Cloudflare Pages or Netlify (both free, and both let you drag and drop the folder). Any host works as long as it uses **https**.

## Step 2: Create your Google sign-in key (OAuth Client ID)

This lets the app ask Google for permission to use its own hidden folder in your Drive.

1. Go to https://console.cloud.google.com and sign in with the Google account you'll use for notes.
2. Use the project picker at the top to choose **New project**. Name it `Stickynotes` and click **Create**, then make sure it's selected.
3. Open **APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.
4. Open **Google Auth Platform** (also listed as *APIs & Services → OAuth consent screen*) and click **Get started**:
   - App name: `Stickynotes`. User support email: your email.
   - Audience: **External**.
   - Contact email: your email. Agree and click **Create**.
5. Under **Audience → Test users**, click **Add users** and add your own Gmail address. Leave the app in **Testing** mode, which is fine for personal use.
6. Under **Clients**, click **Create client**:
   - Application type: **Web application**
   - **Authorized JavaScript origins**, then **Add URI**: `https://YOUR-GITHUB-USERNAME.github.io`
     (the origin only, without `/stickynotes/` and without a trailing slash)
   - Click **Create**, then copy the **Client ID**. It ends in `.apps.googleusercontent.com`.

## Step 3: Give the app your Client ID

Pick **one** of these:

- **Easiest:** open your app's address. On first launch it asks for the Client ID; paste it in. You'll do this once on each new device.
- **Set it for all devices:** in your GitHub repo, open `config.js`, click the pencil icon to edit, and paste the ID between the quotes:
  `googleClientId: "1234-abc.apps.googleusercontent.com"`
  Then click **Commit changes**.

## Step 4: First run

1. Open `https://YOUR-GITHUB-USERNAME.github.io/stickynotes/`
2. Click **Sign in with Google** and choose your account.
   - You may see *"Google hasn't verified this app"*. It's your own app, so click **Continue**.
   - Leave the permission to *see, create and delete its own configuration data in your Google Drive* ticked. That's the hidden app folder, and the app can't see any of your other Drive files.
3. Create your **passphrase**. ⚠️ **If you forget it, your notes can't be recovered**, so write it down somewhere safe.

## Step 5: Install it on each device

| Device | How |
|---|---|
| Android (Chrome) | ⋮ menu → **Install app** (or *Add to Home screen*) |
| iPhone / iPad (Safari) | Share button → **Add to Home Screen** |
| Windows / Mac / Linux (Chrome or Edge) | Install icon at the right of the address bar |

On each new device, open the same address, sign in with the **same Google account** and enter the **same passphrase**. Your notes appear and stay in sync.

---

## Using it

- **Take a note:** choose ✎ Text, ☑ Tick list or ⏰ To-do. One note can hold any mix: use the **Add:** buttons in the editor.
- **Text** supports Markdown: `**bold**`, `*italic*`, `~~strike~~`, `# headings`, `- lists` (indent for nesting), `` `code` ``, `[links](https://…)`, `> quotes`, and tables. Use **Preview** to see the formatted version.
- **Tick lists:** press Enter for a new item. **Tab** / **Shift+Tab** (or ⇥ / ⇤) nest and un-nest items. Ticking a parent ticks everything under it.
- **To-dos:** set a due date and time, then press **DONE**. Overdue items turn red and show in a strip at the top.
- **Colours, pinning and deleting** are at the bottom of the editor. A deleted note can be restored with **Undo** for a few seconds.
- **Sync:** the status at the top right shows the last sync. Tap it to sync now.

## Good to know

- **Sign-in lasts about an hour.** Google's browser sign-in hands out 1-hour passes. When one runs out, notes keep working and saving on the device; tap **Connect Google** or the sync button to catch up. After the first time it's usually a single tap.
- **Reminders** pop up only while the app is open. Turn them on in ⋮ → *Turn on reminders*. Alerts while the app is fully closed would need a push server.
- **"Stay unlocked on this device"** keeps a locked-down key in the browser, so you don't retype your passphrase each time. Use ⋮ → **Lock** on shared computers.
- **Offline:** everything works offline and syncs when you're back online.
- **Export** (⋮ menu) saves a plain, **unencrypted** JSON copy. Keep it somewhere safe.
- **Conflicts:** if the same note is edited on two devices before they sync, the most recent edit to that note wins.

## Updating the app

If you change any file, also open `sw.js` and change `stickynotes-v1` to `stickynotes-v2` (and so on), so devices pick up the new version.

## Security summary

| | |
|---|---|
| In transit | HTTPS to GitHub Pages and Google |
| At rest (Drive and device) | AES-256-GCM. The key comes from your passphrase via PBKDF2-SHA256 with 600,000 rounds and a random salt |
| Who can read notes | Only someone with your passphrase. Google stores only ciphertext |
| Drive access | `drive.appdata` scope: the app's own hidden folder only |
| Page protection | Strict Content-Security-Policy. Note content is always escaped, so it can't run scripts |

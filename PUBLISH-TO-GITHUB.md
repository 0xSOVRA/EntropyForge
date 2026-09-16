# How to publish this on GitHub (for total beginners)

Do this on your **normal computer** (Windows), publishing needs the internet.
Publishing this tool is fine: it contains **no secrets** (your seed/passphrase only
ever appear on screen when you run it offline, never in these files).

---

## Step 0: one-time setup

1. **Make a GitHub account:** go to <https://github.com> -> **Sign up**.
2. **Install Git:**
   - Windows: download from <https://git-scm.com/download/win> and install (click
     Next through all defaults).
   - macOS: open Terminal and type `git --version`, it offers to install if missing.
3. **Tell Git who you are** (once). Open **Git Bash** (Windows) or **Terminal** (Mac):
   ```bash
   git config --global user.name "Your Name"
   git config --global user.email "you@example.com"
   ```

---

## Step 1: create the empty repo on the GitHub website

1. Go to <https://github.com/new>.
2. **Repository name:** e.g. `EntropyForge`.
3. Choose **Public** (or Private if you prefer).
4. **Do NOT** tick “Add a README”, “.gitignore”, or “license”, you already have them.
5. Click **Create repository**.
6. Leave that page open, you’ll need the URL, which looks like:
   `https://github.com/<your-username>/EntropyForge.git`

---

## Step 2: upload your folder from the terminal

Open a terminal **inside your EntropyForge folder**:
- Windows: open the folder in File Explorer -> right-click empty space -> **Open Git
  Bash here**.
- Mac: `cd` into the folder.

Then run these commands **one line at a time** (replace `<your-username>`):

```bash
git init
git add .
git commit -m "Initial commit: offline BIP39 seed & passphrase generator"
git branch -M main
git remote add origin https://github.com/<your-username>/EntropyForge.git
git push -u origin main
```

**On the first `git push`**, a window pops up asking you to sign in to GitHub, a
browser opens, you log in, and it remembers you. That’s normal.

---

## Step 3: done

Refresh your GitHub repo page in the browser. You should see all your files and the
README displayed at the bottom. That URL is now shareable.

---

## To update later (after you change a file)

```bash
git add -A
git commit -m "Describe what you changed"
git push
```

---

## Safety while publishing

- **Never `git add` a file that contains a real seed or passphrase.** This tool never
  writes one, but if you ever redirected output to a file, delete it first. The
  included `.gitignore` blocks common secret filenames as a safety net.
- These publish docs (`PUBLISH-TO-GITHUB.md`) are for you, harmless to keep in the
  repo, or delete before pushing if you’d rather not include them.

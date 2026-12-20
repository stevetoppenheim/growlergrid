# Publishing GrowlerGrid 2.0.0 to GitHub

Two ways to do it. Use **A** if you work in the browser. Use **B** if you
have git on your PC. Both end the same way: the repository shows v2.0.0, and
a tagged release carries the zip.

Repository: https://github.com/stevetoppenheim/growlergrid

---

## A. In the browser (no git needed)

1. **Unzip** `growlergrid-2.0.0.zip` (delivered with
   `growlergrid-2.0.0.zip.sha256` and the banner images) on your PC. You get
   a folder `growlergrid-2.0.0`. To verify the zip first: on macOS or Linux run
   `shasum -a 256 -c growlergrid-2.0.0.zip.sha256`; on Windows run
   `certutil -hashfile growlergrid-2.0.0.zip SHA256` and compare it with the
   value in the `.sha256` file.
2. **Open the repo** on GitHub and make sure you are on the `main` branch.
3. **Upload the files.** Click **Add file → Upload files**. Open the
   `growlergrid-2.0.0` folder, select **everything inside it** (the files and
   the `deploy` and `docs` folders, not the outer folder), and drag it onto the
   page.
   The hidden `.gitignore` file is unchanged, so it doesn't matter if your
   file browser hides it.
   *You should see:* GitHub lists the files. Existing ones (README.md,
   growlergrid.py...) will be replaced; new ones (CHANGELOG.md,
   simulate_artex.py, docs/INSTALL-OPNSENSE.md...) will be added.
4. **Commit.** Commit message: `GrowlerGrid 2.0.0 - ARTEX-hardened`. Select
   **Commit directly to the main branch**, then click **Commit changes**.
5. **Check nothing is left over.** v2 removes nothing that v1 had, so there
   is nothing to delete. Open `README.md` on the repo page.
   *You should see:* the ARTEX-hardened heading, your tribute video under
   the intro, and the Related projects section near the bottom. Both were
   carried over from your current GitHub README.
6. **Create the release.** On the repo page, click **Releases** (right-hand
   side) → **Draft a new release**.
   - **Choose a tag** → type `v2.0.0` → **Create new tag**.
   - Release title: `GrowlerGrid 2.0.0 - ARTEX-hardened`
   - Description: paste the `[2.0.0]` section of `CHANGELOG.md`.
   - Attach binaries: drag in `growlergrid-2.0.0.zip` and
     `growlergrid-2.0.0.zip.sha256`.
   - Leave **Set as the latest release** ticked, then click **Publish release**.
7. **Turn on private vulnerability reporting** (SECURITY.md points people to
   it). Settings → Security → Code security (on some accounts "Advanced
   Security") → **Private vulnerability reporting** → **Enable**.
8. **Set the social preview image.** Settings → General → Social preview →
   **Edit → Upload an image** → `growlergrid-v2.0.0-1280x640.jpg`. This is
   the picture GitHub shows when the repo link is shared.
9. **Update the About box.** On the repo page, click the gear next to
   **About**:
   - Description: `Free, self-maintaining reactive defense for OPNsense, hardened against ARTEX-style autonomous AI attacks.`
   - Website: `https://www.opey.org/opeyit/growlergrid/`
   - Topics: `opnsense`, `firewall`, `crowdsec`, `suricata`, `security`, `artex`, `ai-security`, `honeypot`

   Click **Save changes**.

Done. Anyone can now download the release, and the `main` branch shows v2.

---

## B. With git on your PC

```
git clone https://github.com/stevetoppenheim/growlergrid.git
cd growlergrid
# copy the release in over the old files (adjust the path to where you unzipped it)
cp -R ../growlergrid-2.0.0/. .
git add -A
git status                      # review: modified + new files, nothing unexpected
git commit -m "GrowlerGrid 2.0.0 - ARTEX-hardened"
git tag -a v2.0.0 -m "GrowlerGrid 2.0.0 - ARTEX-hardened"
git push origin main
git push origin v2.0.0
```

Then do steps 6 to 9 of part A in the browser. The tag already exists, so in
step 6 choose `v2.0.0` from the list instead of creating it.

---

## After publishing (2 minutes)

- Open the release page and download the zip once to confirm it works.
- On the website, the GrowlerGrid page can now link to
  `https://github.com/stevetoppenheim/growlergrid/releases/latest`.
- Optional: post the release in the OPNsense forum thread and the subreddits
  you used for v1, leading with "v2.0: hardened against ARTEX".

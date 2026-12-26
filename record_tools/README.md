# Certificate record tool

`ca_records.py` prepares, shows and checks four short records about one certificate file. It never makes or reads a private key, never signs, uses no network, and never overwrites a file. **Its result approves no download, installation or real use.**

The rules are in `installer_guard/ca_artifact.py`, and the final check uses only those. The other commands repeat some of them and add two: the older release must have an earlier date, and the known-bad file has one fixed format.

## Set up

You need Ubuntu on a 64-bit Intel or AMD computer, `curl`, and about 200 MB of free space. This installs nothing on the system. To remove it, delete the folder. Use `bash`.

1. Make a folder and download four files.

   ```sh
   mkdir vortex-records
   cd vortex-records
   get() { curl --proto '=https' --proto-redir '=https' --fail --location --output "$1" "$2"; }
   get python.tar.gz https://github.com/astral-sh/python-build-standalone/releases/download/20261026/cpython-3.11.18%2B20261026-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz
   get cryptography.whl https://files.pythonhosted.org/packages/58/f5/f32332f6ed7c4938c234a69c8a67bb6392fc9923374a7ebc05a405f96d4b/cryptography-51.0.1-cp311-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
   get cffi.whl https://files.pythonhosted.org/packages/f7/a4/4399daaf8f7dfee9d7c3327fdb0426ee041cc63edc358b93911ceb2bfc7a/cffi-2.1.1-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
   get pycparser.whl https://files.pythonhosted.org/packages/b6/ae/315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd7368d8dadf/pycparser-3.12-py3-none-any.whl
   ```

2. Check them. You must see `OK` four times. If not, stop and delete the folder.

   ```sh
   sha256sum --check --strict <<'END'
   17c4978a36c496dc53c08899ef8dad1ad2734f6325f08d6033a1e66419e0af26  python.tar.gz
   aed7bd2c5880af4e8dca50e56433c2f796a024fd6320f6eec904e228fccecae9  cryptography.whl
   34e261f78cb6ceaaa36f42f2613f4380d94d9c759a9c73c769ee6e0247364632  cffi.whl
   a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e  pycparser.whl
   END
   ```

3. Unpack them. A wheel is a zip file, so no installer is needed.

   ```sh
   tar --extract --gzip --file python.tar.gz
   for name in cryptography cffi pycparser; do
     python/bin/python3.11 -I -B -m zipfile -e "$name.whl" python/lib/python3.11/site-packages
   done
   ```

4. Get the tool. Replace `COMMIT` with the 40 characters in your request. Compare both hashes with your request before you go on.

   ```sh
   mkdir installer_guard record_tools records
   source=https://raw.githubusercontent.com/RMx-03/vortex-installer/COMMIT
   get installer_guard/ca_artifact.py "$source/installer_guard/ca_artifact.py"
   get record_tools/ca_records.py "$source/record_tools/ca_records.py"
   sha256sum installer_guard/ca_artifact.py record_tools/ca_records.py
   ```

5. Define a short name for the tool. Repeat this line, from the same folder, in each new terminal.

   ```sh
   tool() { python/bin/python3.11 -I -B record_tools/ca_records.py "$@"; }
   tool --help
   ```

The tool refuses any version other than Python 3.11.18 and cryptography 51.0.1.

## Files

Put all files for a command in `records` under these names:

| Name | Content |
|---|---|
| `cacert.pem` | The certificate file under review |
| `older-cacert.pem` | The same file from the older certifi release |
| `known-bad.pem` | The 20 known-bad certificates |
| `identity`, `publisher`, `baseline`, `review` + `.json` | The records |
| The same four names + `.sig` | Their signatures, 64 bytes each |
| `identity`, `publisher`, `reviewer` + `.pub.der` | The public keys, 44 bytes each |

Certificate files are data. Never install them or open them in a certificate viewer.

## Commands

Exit status 0 means success. After `REFUSED` or `ERROR`, stop and tell the owner. If a command that writes a file fails, delete any incomplete file it created. Warnings about certificate serial numbers are expected, because six old roots have the serial number 0.

`VERSION` is a certifi release and `CERTIFI_COMMIT` its commit. Both are in your request. The code does not check that this commit is the right one, so compare it yourself.

**The owner** builds the known-bad file from a folder with the 20 `.der.bin` files:

```sh
tool pack-known-bad FOLDER records/known-bad.pem
```

**Everyone who signs** follows these steps. The commands in step 2 come after this list.

1. Run `sha256sum records/*.pem`. Compare the result with each hash that your request gives.
2. Build your record yourself. The same input always gives the same bytes, so its SHA-256 must equal that of any copy you were sent. The tool does not overwrite files, so first move that copy to another folder.
3. Run `tool show records/RECORD.json` and read the record. **`show` checks only the form. It does not compare the record with the certificate files.**
4. Just before you sign, run `sha256sum records/RECORD.json`. The result must equal the hash that `show` printed.

**Identity holder:**

```sh
tool hashes records/known-bad.pem
tool identity records --tag VERSION --commit CERTIFI_COMMIT
```

**Publisher-evidence witness.** Take both certificate files from the certifi packages that you checked:

```sh
tool publisher records --tag VERSION --commit CERTIFI_COMMIT
tool hashes records/older-cacert.pem
tool baseline records --tag OLDER_VERSION --commit OLDER_CERTIFI_COMMIT
```

**Reviewer.** Type the four times yourself, in UTC, such as `2031-02-03T04:05:06Z`. `review` does not use the clock. `check` does.

```sh
tool anchors records/cacert.pem
tool review records --advisory-checked-at TIME --upstream-reviewed-at TIME --reviewed-at TIME --expires-at TIME
tool show records/review.json
```

`review` applies the certificate rules but does not check signatures. Check those with `openssl` first. `show` prints the period in which the final check can accept the review. It ends 24 hours after the security-notice check or earlier.

`deny_der` and `deny_spki` are always empty. The tool has no option to fill them.

**Final check.** `records` must hold all 13 files, which is every file in the table except `older-cacert.pem`:

```sh
tool check records --active-review REVIEW_SHA256 --revoked none
```

Get `REVIEW_SHA256` from the reviewer, not from the file. If certificate files are blocked, give their SHA-256 values in place of `none`, with spaces between them. Success is exit status 0 and the line `PASS: CERTIFICATE_POLICY_REVIEWED`. Anything else is not a pass.

## Tests

`test_ca_records.py` has 23 tests. They are separate from the 145 guard tests, whose commands look only in `installer_guard/tests`. The `Record tools` workflow runs them and starts only by hand. It uses the setup above.

All test data is made up, and made-up pins replace the pinned known-bad certificates. The complete check accepts only the real certificate file, by size and Git hash. The tests show these things:

- The tool writes the expected bytes, and refuses unclear input and changed files.
- The complete check refuses a made-up set when it compares the size and Git hash.
- With a stand-in for the Git hash, a made-up set padded to the real size passes the complete check. **This shows that the parts work together, not that the real file passes.**
- The review rules accept the same set and refuse changed ones.
- Only the state `CERTIFICATE_POLICY_REVIEWED` gives exit status 0. This test uses a stand-in result.

Until the real records exist, nothing shows that the real file, the 20 known-bad certificates and real signatures pass together.

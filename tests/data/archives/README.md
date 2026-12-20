These small archives contain only a generated `sample.txt` file and were created
with 7-Zip for importer tests. The encrypted fixtures use the password
`ArchiveTest42`. `encrypted.7z` also encrypts the archive header; `zipcrypto.zip`
uses ZipCrypto and `zip-aes.zip` uses AES-256. `plain.zip` has no password.

The real converter tests are opt-in through `HASHCAT_GUI_TEST_ZIP_EXTRACTOR`
and `HASHCAT_GUI_TEST_7Z_EXTRACTOR`, which point to installed extractor programs.
The normal suite tests process handling with its own test executable.

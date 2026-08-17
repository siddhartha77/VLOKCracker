# VLOKCracker
Quickly kludged together utilities for cracking old VLOK 1 protected games.

# VLOK Licence File Format
VLOK 1.0 encrypts a 48-byte private key with your serial number and game ID. The encryption is AES256-ECB with no padding. Later (1.1+?) versions also used your MAC address as part of the encryption key. Unfortunately, these later version are both next to impossible to crack and are also impossible to distinguish between 1.0 protected games. Games that support 1.1 also support 1.0 (e.g. Ankh 3).

The exact structure of the licence file is:

```
struct VLOKLicence {
	uint8_t		signature[3];		/* 'VLI' */
	uint8_t		version;			/* 1 */
	uint32_t	encryptedChecksum;	/* MurmurHash2 with seed 0xfeeff00f */
	uint32_t	decryptedChecksum;	/* MurmurHash2 with seed 0xfeeff00f */
	uint8_t		payload[48];
};
```

# Macintosh Platform Serial Number Formats
Information is available from [MacRumors](https://forums.macrumors.com/threads/decoding-apple-serials-where-when-hardware-was-assembled-1983-2021-and-apple-model-numbers-1977-present.2310423/) and [OpenCore](https://github.com/acidanthera/OpenCorePkg/blob/master/Utilities/macserial/modelinfo_autogen.h).

# Utility Descriptions
Apple serial numbers can either be old style (11 characters) or new style (12 characters). Versions of the utilities with '-12' are for the new style serial numbers.

## cracker
Does the actual brute forcing of the keyspace. Uses the Intel AES and SHA instructions for speed. Valid serial numbers are output to `output.txt`.

## licence-gen
Generates licence files based on a decryption serial number and target serial number.

## process-output.sh
Reads from `output.txt` and calls `licence-gen` to create a licence file for each valid serial number.

## Then what?
With all those valid licence files, you can then send each one and run the target game. If the game exits with an error, the licence file is invalid. Once the game starts properly you will know you have the right serial number. You can then create a licence file for any target computer using `licence-gen`.

# Building
Since the cracker uses the Intel AES and SHA instructions, you must build with those extensions.
`gcc cracker.c utils/*.c -o cracker -maes -msse4.1 -msha -O4`

# Binary anonymization tools

This repo contains tools to anonymize binary files which are meant as inputs into AI tools primary to avoid refusals and sand-bagging.

## `anonymize_strings.py`

Replaces matching UTF-8 and UTF-16LE strings using a JSON rule file.

```bash
python3 anonymize_strings.py input.exe \
  -json replacements.json \
  -out output.exe
```

Example `replacements.json`:

```json
[
  {
    "find": "Company Name",
    "replacement": "Anonymous"
  },
  {
    "find": "C:\\Users\\Alice",
    "replacement": "C:\\Users\\User"
  }
]
```

Matching is ASCII case-insensitive. Short replacements are padded with null
bytes, and long replacements are truncated to fit the original string.

## `anonymize_pe.py`

Selectively removes metadata from PE32 and PE32+ `.exe`, `.dll`, and `.sys`
files. Every removal is opt-in; using no options creates an unchanged copy.

A common metadata-only command that preserves the entry point and loader data:

```bash
python3 anonymize_pe.py input.exe -out output.exe \
  --remove-resources \
  --remove-rich-header \
  --remove-timestamps \
  --remove-certificates
```

To randomize section names as well:

```bash
python3 anonymize_pe.py input.exe -out output.exe \
  --randomize-section-names
```

For repeatable section names derived from the input file:

```bash
python3 anonymize_pe.py input.exe -out output.exe \
  --randomize-section-names-by-checksum
```

See every available option with:

```bash
python3 anonymize_pe.py --help
```

Options such as `--remove-entry-point`, `--remove-imports`,
`--remove-subsystem`, and `--remove-image-characteristics` can make the output
unloadable. `--remove-loader-metadata` enables all of these destructive loader
options and reproduces the script's former behavior.

## Using both scripts

Run the string replacement first, then remove PE metadata:

```bash
python3 anonymize_strings.py input.exe -json replacements.json -out stage1.exe
python3 anonymize_pe.py stage1.exe -out final.exe \
  --remove-resources --remove-rich-header --remove-timestamps \
  --remove-certificates
```

Keep a backup of the original file. Any byte change invalidates an existing
digital signature, and removing resources can affect programs that use them.

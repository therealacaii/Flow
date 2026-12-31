#!/usr/bin/env python3
"""Check CycloneDX 1.5 structure against the pinned, offline schema bundle."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import cyclonedx
import fastjsonschema


SCHEMAS = {
    "bom-1.5.SNAPSHOT.schema.json": "7e88444a06e0924f13dc3833cda313872c772763b47a4e1ac55e77992b8f0a44",
    "spdx.SNAPSHOT.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    "jsf-0.82.SNAPSHOT.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}


def schema(name):
    base = Path(cyclonedx.__file__).parent / "schema/_res"
    if name not in SCHEMAS:
        raise ValueError("unapproved schema reference")
    data = (base / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != SCHEMAS[name]:
        raise ValueError("review the changed CycloneDX schemas")
    return json.loads(data)


def local(url):
    return schema(Path(urlsplit(url).path).name)


def validate(files):
    # Format annotations (e.g. IRIs) are outside this structural check.
    # Compile only trusted schemas, never schema text from an input document.
    check = fastjsonschema.compile(schema("bom-1.5.SNAPSHOT.schema.json"),
                                   handlers={"http": local, "https": local, "file": local},
                                   use_formats=False, use_default=False)
    for file in files:
        data = json.loads(file.read_bytes())
        if data.get("specVersion") != "1.5" or not data.get("components"):
            raise ValueError("unexpected CycloneDX version or missing components")
        try:
            check(data)
        except fastjsonschema.JsonSchemaException as error:
            raise ValueError(f"{file.name}: {error.path} violates {error.rule}") from None
        print(f"PASS: {file.name}, {len(data['components'])} components (CycloneDX 1.5)")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files", nargs="+", type=Path)
    validate(cli.parse_args().files)

"""List every packaged file and its SHA-256 digest in CycloneDX JSON."""

import hashlib
import json
import sys
import tarfile
from pathlib import Path


def build_sbom(archive, version, revision):
    files = []
    with tarfile.open(archive, "r:gz") as package:
        for member in package:
            if member.isfile():
                with package.extractfile(member) as source:
                    digest = hashlib.sha256(source.read()).hexdigest()
                files.append({
                    "type": "file", "name": member.name,
                    "hashes": [{"alg": "SHA-256", "content": digest}],
                })
    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": {
                "type": "application", "name": "LinSecGuard", "version": version,
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(Path(archive).read_bytes()).hexdigest()}],
                "properties": [{"name": "linsecguard:git_revision", "value": revision}],
            },
        },
        "components": files,
    }


if __name__ == "__main__":
    print(json.dumps(build_sbom(*sys.argv[1:]), indent=2))

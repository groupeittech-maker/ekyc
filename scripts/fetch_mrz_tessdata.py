"""Download the OCR-B MRZ traineddata for Tesseract.

Community model trained specifically on the ICAO OCR-B font used by machine
readable zones (passports TD3, TD1/TD2 cards). Source: DoubangoTelecom/
tesseractMRZ, referenced by the official Tesseract tessdoc contributions page.
The generic ``eng`` data confuses MRZ glyphs (0/O, 1/I, 5/S, 8/B); measured on
field passports the check digits all failed with eng while this model reads
them correctly. Falls back silently to eng when absent.

Usage:
    python -m scripts.fetch_mrz_tessdata
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import httpx

from app.engines.providers.models import model_dir

SOURCE_URL = (
    "https://github.com/DoubangoTelecom/tesseractMRZ/raw/master/"
    "tessdata_best/mrz.traineddata"
)
# sha256 of the downloaded file — pinned so the provisioned model is the one
# that was actually measured (11,396,382 bytes).
EXPECTED_SHA256 = "e44f5b7a6bdd3f382ef3bfa84ee0057f5897946a84a094c26910e0a124f3a9bd"


def main() -> None:
    destination = model_dir() / "tessdata" / "mrz.traineddata"
    if destination.exists():
        if hashlib.sha256(destination.read_bytes()).hexdigest() == EXPECTED_SHA256:
            print("  = mrz.traineddata already present")
            return
        print("  ! mrz.traineddata has an unexpected checksum — re-fetching")

    print("  + downloading mrz.traineddata (OCR-B) ...")
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(".tmp")
    digest = hashlib.sha256()
    with httpx.stream("GET", SOURCE_URL, follow_redirects=True, timeout=120.0) as response:
        response.raise_for_status()
        with open(tmp, "wb") as fh:
            for chunk in response.iter_bytes():
                digest.update(chunk)
                fh.write(chunk)
    if digest.hexdigest() != EXPECTED_SHA256:
        tmp.unlink(missing_ok=True)
        raise RuntimeError("mrz.traineddata checksum mismatch — refusing untrusted model")
    os.replace(tmp, destination)  # atomic — no half-downloaded model
    print(f"    saved to {destination}")


if __name__ == "__main__":
    main()

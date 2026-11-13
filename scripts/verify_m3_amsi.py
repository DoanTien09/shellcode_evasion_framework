"""
Manual verification Phase 3D — AMSI bypass.

Build persistent .exe vào output/loaders/, transfer sang VM để test.

Usage:
    python scripts/verify_m3_amsi.py           # build + print VM instructions
    python scripts/verify_m3_amsi.py --run     # build + run locally (WARNING)
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.m3_loader.amsi import generate_full_amsi_test_source
from src.m3_loader.builder import LoaderBuilder


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--run", action="store_true",
        help="Run locally after build (WARNING: Defender might flag)",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=Path("output/loaders"),
    )
    args = parser.parse_args()

    print("=" * 60)
    print("MANUAL VERIFICATION — Phase 3D (AMSI Bypass)")
    print("=" * 60)

    # ─── Build ─────────────────────────────────────────────────
    args.output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_name = f"amsi_test_{timestamp}.exe"

    source = generate_full_amsi_test_source()
    builder = LoaderBuilder()
    result = builder.build(
        template_source=source,
        placeholders={},
        output_dir=args.output_dir,
        output_name=output_name,
        cflags=["-O2", "-s"],
    )

    sha256 = hashlib.sha256(result.binary_path.read_bytes()).hexdigest()
    print(f"\n[+] Build OK")
    print(f"    Binary: {result.binary_path.absolute()}")
    print(f"    Size:   {result.size_bytes} bytes")
    print(f"    SHA256: {sha256}")

    # ─── Optional local run ────────────────────────────────────
    if args.run:
        print("\n" + "!" * 60)
        print("!!  WARNING: Running AMSI patch on local machine")
        print("!!  Windows Defender might flag/delete the .exe")
        print("!!  Recommended: test on VM instead")
        print("!" * 60)
        input("\nPress ENTER to continue or Ctrl+C to abort...")

        print("\n[+] Running locally...")
        start = time.perf_counter()
        proc = subprocess.run(
            [str(result.binary_path)],
            capture_output=True, text=True, timeout=30,
        )
        elapsed = (time.perf_counter() - start) * 1000
        print(f"    Exit:    {proc.returncode}")
        print(f"    Runtime: {elapsed:.0f}ms")
        print(f"    Stdout:")
        for line in proc.stdout.strip().split("\n"):
            print(f"      {line}")
        if proc.stderr:
            print(f"    Stderr: {proc.stderr.strip()}")

    # ─── VM instructions ───────────────────────────────────────
    print("\n" + "=" * 60)
    print("NEXT STEPS — Test on VM")
    print("=" * 60)
    print(f"""
1. Transfer file to VM:
   {result.binary_path.absolute()}

   → Shared folder: \\\\vmware-host\\Shared Folders\\loaders\\
   → Or SCP: scp "{result.binary_path}" user@192.168.56.20:C:/test/

2. REVERT SNAPSHOT FIRST (critical!).

3. Verify Defender is ON (this test needs AMSI active):
   PowerShell on VM:
     Get-MpComputerStatus | Select RealTimeProtectionEnabled

4. Run loader on VM:
   .\\{output_name}

5. Expected output:
   [+] AMSI Bypass Test (Phase 3D)
   [+] Platform: x64 Windows

   [1] Testing AmsiScanBuffer BEFORE patch...
       state=0 (normal — AMSI active)

   [2] Applying AMSI patch...
       disable_amsi() = 0 (OK)

   [3] Testing AmsiScanBuffer AFTER patch...
       state=1 (patched — returns E_INVALIDARG)

   [4] Verification:
       ✓ AMSI BYPASS VERIFIED
       Before: HRESULT=0 (normal)
       After:  HRESULT=0x80070057 (E_INVALIDARG)

6. Check Defender event log (may or may not show detection):
   Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 20

7. REVERT SNAPSHOT AGAIN after test.

8. Screenshot the output + save for thesis report.
""")

    return 0


if __name__ == "__main__":
    sys.exit(main())
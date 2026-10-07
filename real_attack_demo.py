"""
Real Attack Simulator Process for ProcessDNA Live OS Demo.
Run this in a separate terminal during the demo to create a real, live process
that ProcessDNA will detect from your operating system process table.
"""

import os
import sys
import time

def main():
    pid = os.getpid()
    print("=" * 60)
    print(f"  [!] SUSPICIOUS SIMULATED PAYLOAD RUNNING")
    print(f"  [+] Real Process ID (PID): {pid}")
    print(f"  [+] Process Name: {os.path.basename(sys.executable)}")
    print(f"  [+] Target Argument: payload_credential_exfil_demo")
    print("=" * 60)
    print("[*] Process is now alive in your Windows task list.")
    print("[*] Now go to the ProcessDNA dashboard and click:")
    print("    -> 'Scan Host OS Processes'")
    print("[*] ProcessDNA will identify this exact PID and flag it!")
    print("\n[+] Sleeping... Press Ctrl+C anytime to stop this process.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Process stopped by user.")

if __name__ == "__main__":
    main()

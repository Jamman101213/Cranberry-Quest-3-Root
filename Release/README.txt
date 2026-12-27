Cranberry - Quest 3 one-click root
==================================

1. Extract this folder to a short path, for example:
   Downloads\Cranberry-Quest-3-Root
2. Connect the Quest 3 over ADB (USB or Wireless debugging). Keep the
   headset unlocked while it connects so you can approve the USB debugging
   prompt.
3. Double-click ROOT.bat.
4. Keep the window open until it reports SUCCESS or an error.

Supported device: Quest 3 (eureka) on the verified build and kernel.
The launcher refuses other builds.

Important:
- Start from a fresh boot in the normal enforcing state. The flow allows
  one probe and up to three exploit attempts per boot. Before the probe and
  before each exploit attempt, it puts the display to sleep and checks that
  the headset is asleep while ADB stays connected.
- A clean stage-1 miss is retried automatically, up to three attempts on
  the same boot. If all three attempts miss, or if any other failure occurs
  or the run is interrupted, reboot the headset before running ROOT.bat again.
- Close any other ROOT.bat window before starting; only one run may be
  active at a time.
- The run does not flash, format, mount, or write any partition. It is
  runtime-only and leaves SELinux Permissive. The device safety package is
  left installed and untouched.
- Existing Magisk manager apps (official, forks, and older builds) are removed
  before the bundled HorizonX Magisk manager (com.horizonx.magisk) is
  installed, so the manager always matches this package.
- In HorizonX Magisk, the Superuser screen has a REFRESH button at the top of
  the list to reload installed apps without restarting the manager.
- No separate ADB installation is needed. The package includes
  platform-tools\adb.exe with its Microsoft Windows DLLs, upstream NOTICE.txt
  and source.properties. ROOT.bat uses the bundled copy first, then falls
  back to an SDK installation or PATH.
- Requires Windows PowerShell 5.1 or PowerShell 7.
- Encryption and obfuscation are defense-in-depth only. They raise the cost
  of casual static reading but do not make the exploit binary or payload
  unrecoverable, and no claim of unbreakable obfuscation is made.
- No destructive or invasive anti-analysis behavior (anti-debug traps,
  anti-VM checks, self-modifying code, or filesystem tampering) is included.

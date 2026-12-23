# echoes-fps-unlock

[Русский](README.ru.md)

Unofficial frame pacing patch for EVE Echoes on Android ARM64. It lets the engine render extra frames between logic updates. With a 30 Hz logic target and a 120 Hz display, the engine can render four frames per logic step.

> [!WARNING]
> **Risk of account suspension or permanent ban.** This patch modifies the EVE Echoes game client. Using a modified client may violate the game’s rules and lead to a temporary suspension or permanent ban, even if you only use it to increase FPS.

## Compatibility

Only the unmodified single APK for **1.9.197 (287)** is supported. Supply your own copy. Check its SHA-256 with `Get-FileHash "C:\input\stock.apk"` in PowerShell. The expected value is

~~~text
cad65a6c64ee33c63c363589899b95c10286a129d50f9801b86a3b0f9c999075
~~~

## Build on Windows x64

Install Python 3.13, Android SDK Build Tools 36.0.0 and NDK 29.0.14206865. Set `ANDROID_HOME` to the SDK root. Run these commands from the project directory in PowerShell, replacing the example APK path. Keep Python assertions enabled.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe build.py "C:\input\stock.apk"
~~~

The builder checks the input, ARM64 instructions, patched library hash, manifest, archive contents and alignment. It writes `dist/EVE-FPS-unsigned.apk` and a JSON report. For another build, pass a new path with `--out`. No phone connection is required.

## Sign the APK

Install a JDK and make sure `keytool` is available in PowerShell. Keep your keystore outside the repository. If you already have a key, skip creation and adjust the path and alias below. Keep the same key for future updates.

~~~powershell
keytool -genkeypair -keystore "$HOME\key.jks" -alias fps -keyalg RSA -keysize 3072 -validity 10000
~~~

Sign and verify the APK. Enter passwords when prompted.

~~~powershell
$tool = "$env:ANDROID_HOME\build-tools\36.0.0\apksigner.bat"
& $tool sign --ks "$HOME\key.jks" --ks-key-alias fps --out dist/EVE-FPS.apk dist/EVE-FPS-unsigned.apk
& $tool verify --verbose dist/EVE-FPS.apk
~~~

The signed file is `dist/EVE-FPS.apk`. The app uses the stock icon and the name **EVE FPS**. Its package `com.netease.eve.en_unl` can coexist with the original `com.netease.eve.en`. An existing copy of the same package requires the same signing key for updates. Uninstalling it can erase local data. The builder never installs anything on your phone.

## How it works

`frame_schedule.py` modifies two sections of `libclient.so`. At targets of 30 FPS or higher, `AndroidApp::OnFrame` skips the outer wait. `GameFrameLoop::DoFrame` keeps the logic period and allows extra render passes. A delay of 2.5 periods or more resets the deadline. The engine runs at most one logic step per frame, so stalls can slow logic down.

Actual performance depends on display settings, GPU load and thermal limits.

## Measurements on Lenovo Legion Y70

At 144 Hz, engine counters averaged **29.98 logic updates/s** and **143.90 render passes/s**. In a separate hangar test at 120 Hz, Android recorded **120.02 presentations/s** over 59.91 seconds.

The public build has no added frame logger. These measurements do not establish image uniqueness or server tick rate.

---

Project is not affiliated with or endorsed by NetEase Games. All trademarks belong to their respective owners.

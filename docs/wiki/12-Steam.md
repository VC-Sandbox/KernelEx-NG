# 12. Steam

Valve ended Steam for 32-bit Windows on 1 January 2026. The last 32-bit client (January 2026) is still on Valve's servers and stays at
that version by itself. With KernelEx-NG it runs on Windows 98 SE. Valve can switch it off at any time, and it gets no security updates.

## What works

| Step | State |
|---|---|
| Install | Valve's own `SteamSetup.exe`, on a clean Windows 98 SE with KernelEx-NG's default settings; Steam then updates itself |
| Sign in | name, password, Steam Guard; "Remember me" |
| Store, library, friends | shown |
| Download and install games | works |
| Runtimes a game needs (Visual C++ 2015-2022) | installed by Steam. Older ones (2008, 2010, 2013) need Microsoft's setup, those of 2010 and 2013 also Internet Explorer 6 SP1 (MSXML 3) |
| Starting games | works; Steam's overlay DLL is loaded into the game, the overlay itself was not tried |

## Two kinds of games

Steam often delivers a newer build of an old game. What decides is the program file, not the year of the game:

* **Built for Windows 95/98** (operating system version 4.0): runs natively. Its calls go to Windows 98; only Steam's DLLs inside it use KernelEx-NG.
* **32-bit, built for Windows XP or later**: runs through KernelEx-NG, as far as the graphics card's Windows 98 driver has what it needs.
* **64-bit**: cannot run. If an older 32-bit build exists, Steam's own console may still offer it (`download_depot`).

## Games

Tested in a virtual machine without a real graphics card, so speed, sound and OpenGL drivers say little about a real PC.

| Game | Steam's current build | Result |
|---|---|---|
| Plants vs. Zombies: Game of the Year | for Windows 95/98 | native; title screen, main menu, start of level 1-1 |
| Half-Life | 32-bit, 2024 | runs; single player for more than 5 minutes through several level changes with the software renderer. OpenGL runs too, with wrong colours from the virtual machine's OpenGL driver |
| Geometry Dash 2.2 (current) | 64-bit | cannot run |
| Geometry Dash 2.204 (last 32-bit build) | 32-bit, for Windows XP | starts to its main menu; playing a level was not tested. Steam may offer an update to the 64-bit build: do not take it |
| Half-Life 2 (with Episodes and Lost Coast) | 32-bit, Direct3D 9 | needs the build after 220. Menu, first levels, walking, saving and loading work; about one picture per second in the virtual machine, which has no graphics card. Without internet Steam asks about the cloud sync first |
| Among Us (since 29 September 2026) | 64-bit | cannot run |
| Among Us (July 2026, depot 945361, manifest 1397756378225229500) | 32-bit, Unity 2022.3 | the engine and the game's code start with the build after 220, then: "Failed to initialize graphics". This build has graphics for Direct3D 11 only, which Windows 98 does not have; Unity's `-force-glcore` does not help ("was not built from editor") |

## Good to know

* Do not join servers protected by VAC, Valve's anti-cheat: KernelEx-NG adapts modern programs in memory while they run, Steam's own included. The files on disk are not changed. Steam's agreement forbids modifying its software; whether Valve minds this is not known.
* Steam shows a red bar saying that 32-bit Windows is no longer supported. That is expected.

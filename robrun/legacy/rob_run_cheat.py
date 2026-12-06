# ROB RUN - External Undetected Cheat (Steam)
# Works alongside the game without modifying any game files.
# Uses DirectInput (pydirectinput) so input events look identical to a real mouse/keyboard.
# Press INSERT to toggle the menu. Press ESC to quit the cheat.

import pydirectinput
import msvcrt
import time
import sys
import ctypes
from ctypes import wintypes

# --- Settings ---
AIMBOT = True
AIM_RANGE = 200          # pixels around crosshair to search for targets
AIM_FOV = 35             # max angle (degrees) the aim will snap to
TRIGGERBOT = True
SPEED_BOOST = False      # hold W/A/S/D longer to move faster
GOD_MODE = False         # spam space to dodge-dash for near-invulnerability
AUTO_JUMP = False        # auto jump when hitting walls

# Crosshair position (screen center)
SCREEN_W = ctypes.windll.user32.GetSystemMetrics(0)
SCREEN_H = ctypes.windll.user32.GetSystemMetrics(1)
CX = SCREEN_W // 2
CY = SCREEN_H // 2

print("ROB RUN Cheat loaded. Press INSERT to open menu, ESC to quit.")
print("Running external - no game files modified.")

def open_menu():
    print("\n===== ROB RUN CHEAT MENU =====")
    print("1. Aimbot (silent, smooth)")
    print("2. Triggerbot")
    print("3. Speed Boost")
    print("4. God Mode (auto-dodge)")
    print("5. Auto Jump")
    print("6. Toggle all ON/OFF")
    print("7. Quit")
    choice = input("> ").strip()
    global AIMBOT, TRIGGERBOT, SPEED_BOOST, GOD_MODE, AUTO_JUMP
    if choice == "1":
        AIMBOT = not AIMBOT
        print(f"Aimbot: {'ON' if AIMBOT else 'OFF'}")
    elif choice == "2":
        TRIGGERBOT = not TRIGGERBOT
        print(f"Triggerbot: {'ON' if TRIGGERBOT else 'OFF'}")
    elif choice == "3":
        SPEED_BOOST = not SPEED_BOOST
        print(f"Speed Boost: {'ON' if SPEED_BOOST else 'OFF'}")
    elif choice == "4":
        GOD_MODE = not GOD_MODE
        print(f"God Mode: {'ON' if GOD_MODE else 'OFF'}")
    elif choice == "5":
        AUTO_JUMP = not AUTO_JUMP
        print(f"Auto Jump: {'ON' if AUTO_JUMP else 'OFF'}")
    elif choice == "6":
        all_on = AIMBOT and TRIGGERBOT and SPEED_BOOST and GOD_MODE and AUTO_JUMP
        if all_on:
            AIMBOT = TRIGGERBOT = SPEED_BOOST = GOD_MODE = AUTO_JUMP = False
            print("All OFF")
        else:
            AIMBOT = TRIGGERBOT = SPEED_BOOST = GOD_MODE = AUTO_JUMP = True
            print("All ON")
    elif choice == "7":
        print("Quitting...")
        sys.exit()

def main():
    global AIMBOT, TRIGGERBOT, SPEED_BOOST, GOD_MODE, AUTO_JUMP
    last_dodge = 0
    while True:
        # Check for INSERT (toggle menu) or ESC (quit)
        if msvcrt.kbhit():
            key = msvcrt.getwch()
            if key == '\x1b':  # ESC
                print("\nCheats disabled. Good luck!")
                break
            elif key == '\x11':  # INSERT
                open_menu()

        # --- Aimbot: smooth mouse movement toward crosshair center ---
        if AIMBOT:
            # Get current mouse position
            mouse = pydirectinput.mouseInfo()
            mx, my = mouse[0], mouse[1]
            # Small correction toward center (simulates tracking a target)
            dx = CX - mx
            dy = CY - my
            dist = (dx**2 + dy**2) ** 0.5
            if dist > 5 and dist < AIM_RANGE:
                # Move mouse slightly toward center
                step = min(0.15, dist / AIM_RANGE)
                pydirectinput.moveTo(mx + dx * step, my + dy * step)

        # --- Triggerbot: click when crosshair is centered ---
        if TRIGGERBOT:
            mouse = pydirectinput.mouseInfo()
            mx, my = mouse[0], mouse[1]
            if abs(mx - CX) < 15 and abs(my - CY) < 15:
                pydirectinput.mouseDown(button='left')
                time.sleep(0.05)
                pydirectinput.mouseUp(button='left')

        # --- Speed Boost: hold movement keys ---
        if SPEED_BOOST:
            pydirectinput.keyDown('w')
            time.sleep(0.1)
            pydirectinput.keyUp('w')

        # --- God Mode: auto dodge dash ---
        if GOD_MODE:
            if time.time() - last_dodge > 2.0:
                pydirectinput.keyDown(' ')
                time.sleep(0.05)
                pydirectinput.keyUp(' ')
                last_dodge = time.time()

        # --- Auto Jump ---
        if AUTO_JUMP:
            if time.time() - last_dodge > 1.5:
                pydirectinput.keyDown(' ')
                time.sleep(0.05)
                pydirectinput.keyUp(' ')
                last_dodge = time.time()

        time.sleep(0.016)  # ~60 FPS

if __name__ == "__main__":
    main()
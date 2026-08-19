#include <iostream>
#include <iomanip>
#include <windows.h>
#include "library/interception.h"

enum ScanCode
{
    SCANCODE_ESC  = 0x01,
    SCANCODE_CTRL = 0x1D,
    SCANCODE_ALT  = 0x38,
    SCANCODE_DEL  = 0x53
};

static volatile bool g_running = true;

BOOL WINAPI ConsoleCtrlHandler(DWORD signal)
{
    if (signal == CTRL_C_EVENT || signal == CTRL_CLOSE_EVENT)
    {
        g_running = false;
        return TRUE;
    }
    return FALSE;
}

int main()
{
    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    std::cout << "====================================================\n";
    std::cout << " Interception - Ctrl + Alt + Del Interceptor Demo   \n";
    std::cout << "====================================================\n";

    InterceptionContext context = interception_create_context();
    if (!context)
    {
        std::cerr << "\n[ERROR] Could not connect to Interception driver.\n";
        std::cerr << "Make sure:\n";
        std::cerr << "  1. The driver is installed (install-interception.exe /install)\n";
        std::cerr << "  2. You have rebooted your PC after installation.\n";
        std::cerr << "  3. You are running this with appropriate permissions.\n";
        return 1;
    }

    // Set filter to intercept all keyboard state changes
    interception_set_filter(context, interception_is_keyboard, INTERCEPTION_FILTER_KEY_ALL);

    std::cout << "[STATUS] Driver connected successfully.\n";
    std::cout << "[STATUS] Monitoring keyboard events...\n";
    std::cout << "[INFO]   Press [ESC] or [Ctrl+C] to stop and exit.\n\n";

    InterceptionDevice device;
    InterceptionKeyStroke stroke;

    bool l_ctrl_down = false;
    bool r_ctrl_down = false;
    bool l_alt_down  = false;
    bool r_alt_down  = false;

    while (g_running && interception_receive(context, device = interception_wait(context), (InterceptionStroke *)&stroke, 1) > 0)
    {
        bool is_e0 = (stroke.state & INTERCEPTION_KEY_E0) != 0;
        bool is_up = (stroke.state & INTERCEPTION_KEY_UP) != 0;

        // Track Control key
        if (stroke.code == SCANCODE_CTRL)
        {
            if (is_e0)
                r_ctrl_down = !is_up;
            else
                l_ctrl_down = !is_up;
        }

        // Track Alt key
        if (stroke.code == SCANCODE_ALT)
        {
            if (is_e0)
                r_alt_down = !is_up;
            else
                l_alt_down = !is_up;
        }

        bool ctrl_pressed = l_ctrl_down || r_ctrl_down;
        bool alt_pressed  = l_alt_down  || r_alt_down;

        // Exit on Escape key press
        if (stroke.code == SCANCODE_ESC && !is_up)
        {
            std::cout << "\n[INFO] [ESC] pressed. Exiting cleanly...\n";
            break;
        }

        // Detect Delete key while Ctrl and Alt are held
        if (stroke.code == SCANCODE_DEL && ctrl_pressed && alt_pressed)
        {
            std::cout << "[INTERCEPTED] Ctrl + Alt + Delete detected -> BLOCKED (keystroke dropped)\n";
            // Do NOT call interception_send. Dropping the stroke prevents Windows from receiving it.
            continue;
        }

        // Forward all other keystrokes to the operating system
        interception_send(context, device, (InterceptionStroke *)&stroke, 1);
    }

    interception_destroy_context(context);
    std::cout << "[STATUS] Interception context destroyed. Normal keyboard operation restored.\n";

    return 0;
}

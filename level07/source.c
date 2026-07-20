/*
 * OverRide Level07 - Reconstructed Source Code (CORRECTED)
 * This is the reconstructed C source code for the level07 binary
 * from the OverRide series (42 School CTF)
 *
 * CRITICAL: This binary has a STACK CANARY!
 * This means we cannot overwrite EIP directly.
 * We must use GOT overwrite instead.
 *
 * Key concepts demonstrated:
 * - Integer overflow vulnerability
 * - Arbitrary memory write via out-of-bounds array access
 * - Stack canary protection
 * - GOT (Global Offset Table) overwrite
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Function: clear_stdin
 * ----------------------
 * Clears the stdin buffer by reading characters until newline or EOF.
 */
void clear_stdin()
{
    char curr;

    while(1)
    {
        curr = getchar();
        if (curr == '\n' || curr == -1)
            return;
    }
}

/*
 * Function: get_unum
 * -----------------
 * Reads an unsigned integer from stdin.
 */
unsigned int get_unum()
{
    unsigned int res;

    fflush(stdout);
    scanf("%u", &res);
    clear_stdin();
    return res;
}

/*
 * Function: store_number
 * ---------------------
 * Stores a number in the meat array at a user-specified index.
 *
 * THE VULNERABILITY:
 *   There is NO bounds checking on idx_input. The array meat[]
 *   only has 16 elements, but we can write to ANY index.
 *
 * THE RESTRICTION:
 *   The function checks if the index is a multiple of 3.
 *   If it is, the write is blocked (reserved for wil).
 *
 * THE BYPASS:
 *   Using integer overflow, we can provide a very large index that
 *   wraps around modulo 2^32 to reach our target while having
 *   idx_input % 3 != 0 (passing the check).
 */
int store_number(int *meat)
{
    unsigned int num_input = 0;
    unsigned int idx_input = 0;
    unsigned int temp1 = 0xaaaaaaab;  // Modular multiplicative inverse of 3 mod 2^32

    printf(" Number: ");
    num_input = get_unum();
    printf(" Index: ");
    idx_input = get_unum();

    /*
     * Mathematical check to see if idx_input is a multiple of 3.
     *
     * The operations use modular arithmetic:
     *   0xaaaaaaab is the multiplicative inverse of 3 modulo 2^32
     *   This means: 3 * 0xaaaaaaab ≡ 1 (mod 2^32)
     *
     * The check effectively determines if idx_input % 3 == 0.
     * If so, the index is "reserved for wil" and blocked.
     */
    idx_input += temp1;
    temp1 = temp1 >> 1;
    unsigned int temp2 = temp1;
    temp2 *= 2;
    temp2 += temp1;
    unsigned int temp3 = 0xaaaaaaab - temp2;

    if(temp3 != 0 || num_input >> 0x18 != 0xb7)
    {
        /*
         * THE VULNERABILITY:
         * No bounds checking! idx_input can be ANY value.
         * This allows writing to arbitrary memory locations.
         *
         * Since the array is on the stack but we can write anywhere,
         * we can write to the GOT (Global Offset Table) which is
         * at a fixed address (0x0804xxxx) due to No PIE.
         */
        meat[idx_input] = num_input;
        return 0;
    }
    puts(" *** ERROR! ***");
    puts("   This index is reserved for wil!");
    puts(" *** ERROR! ***");
    return 1;
}

/*
 * Function: read_number
 * ----------------------
 * Reads and displays a number from the meat array at a user-specified index.
 */
int read_number(unsigned int *meat)
{
    int num_input = 0;

    printf(" Index: ");
    num_input = get_unum();
    printf(" Number at data[%u] is %u \n", num_input, meat[num_input]);
    return 0;
}

/*
 * Function: main
 * -------------
 * Entry point of the program.
 *
 * CRITICAL: This binary has a STACK CANARY!
 * The compiler inserts canary checks to detect stack overflows.
 * If the canary is corrupted, __stack_chk_fail() is called.
 *
 * Flow:
 *   1. Clear all argv and envp strings (anti-exploitation)
 *   2. Initialize meat[16] array
 *   3. Display menu and process commands
 *
 * THE VULNERABILITY:
 *   store_number allows arbitrary memory write without bounds checking.
 *
 * THE ATTACK STRATEGY:
 *   Since we cannot overwrite EIP (canary would be corrupted),
 *   we overwrite __stack_chk_fail@GOT with system() address.
 *   When the canary check fails, it calls system() instead of aborting.
 */
int main(int argc, char **argv, char **envp)
{
    char **argv_stack = argv;
    char **envp_stack = envp;
    int op_ret = 0;
    char user_cmd[20] = {0};
    int meat[16];             // 64 bytes (16 integers)

    memset(meat, 0, 16);

    /*
     * ANTI-EXPLOITATION: Clear all argv strings.
     * Prevents shellcode injection via command-line arguments.
     */
    while(argv_stack)
    {
        memset(*argv_stack, 0, strlen(*argv_stack));
        ++argv_stack;
    }

    /*
     * ANTI-EXPLOITATION: Clear all envp strings.
     * Prevents shellcode injection via environment variables.
     */
    while(envp_stack)
    {
        memset(*envp_stack, 0, strlen(*envp_stack));
        ++envp_stack;
    }

    puts("----------------------------------------------------\n"
         "  Welcome to wil's crappy number storage service!   \n"
         "----------------------------------------------------\n"
         " Commands:                                          \n"
         "    store - store a number into the data storage    \n"
         "    read  - read a number from the data storage     \n"
         "    quit  - exit the program                        \n"
         "----------------------------------------------------\n"
         "   wil has reserved some storage :>                 \n"
         "----------------------------------------------------\n");

    while(1)
    {
        op_ret = 1;
        printf("Input command: ");
        fgets(user_cmd, 20, stdin);
        user_cmd[strcspn(user_cmd, "\n")] = 0;

        if (!strncmp(user_cmd, "store", 5))
            op_ret = store_number(meat);
        else if (!strncmp(user_cmd, "read", 4))
            op_ret = read_number(meat);
        else if (!strncmp(user_cmd, "quit", 4))
            break;

        if (!op_ret)
            printf(" Completed %s command successfully\n", user_cmd);
        else
            printf(" Failed to do %s command\n", user_cmd);

        memset(user_cmd, 0, 20);
        op_ret = 1;
    }
    return 0;
}

/*
 * ============================================================================
 * EXPLOITATION WALKTHROUGH (CORRECTED FOR STACK CANARY)
 * ============================================================================
 *
 * CRITICAL DISCOVERY: This binary has a STACK CANARY!
 *
 * checksec output:
 *   RELRO: Partial
 *   STACK CANARY: FOUND
 *   NX: Disabled
 *   PIE: No
 *
 * This means:
 *   - We CANNOT overwrite EIP directly (canary would be corrupted)
 *   - We CAN write to the GOT (Partial RELRO)
 *   - We CAN execute shellcode from the stack (NX disabled)
 *
 * Goal: Overwrite __stack_chk_fail@GOT with system() address.
 *        When canary check fails, system() is called instead of aborting.
 *
 * Step 1: Find meat[] address in GDB
 *         gdb ./level07 -> break main -> run -> x/20x $esp
 *         Look for the meat array on the stack.
 *
 * Step 2: Find __stack_chk_fail@GOT
 *         objdump -R ./level07 | grep __stack_chk_fail
 *         -> e.g., 0x0804a018
 *
 * Step 3: Calculate index to reach __stack_chk_fail@GOT from meat[]
 *         idx = (__stack_chk_fail_GOT - meat_address) / 4
 *         This will be a large unsigned number (integer overflow).
 *
 *         Example:
 *         If meat is at 0xffffd540 and GOT is at 0x0804a018:
 *         idx = (0x0804a018 - 0xffffd540) / 4
 *             = (134520856 - 4294956352) / 4
 *             = (-4160435496) / 4
 *             = -1040108874 (in signed)
 *             = 3254858422 (in unsigned)
 *
 *         Verify: 3254858422 % 3 = ?
 *         3254858422 = 3 * 1084952807 + 1
 *         So 3254858422 % 3 = 1 (NOT a multiple of 3, allowed!)
 *
 * Step 4: Find system() address
 *         gdb ./level07 -batch -ex "p system"
 *         -> e.g., 0xf7e6aed0
 *
 * Step 5: Write system() to __stack_chk_fail@GOT
 *         store system_address at index 3254858422
 *
 * Step 6: Trigger canary failure
 *         Overwrite something near the canary to trigger the check.
 *         Or simply return from main (the canary might be fine,
 *         but we need to trigger __stack_chk_fail somehow).
 *
 *         Alternative: Overwrite another GOT entry that gets called
 *         after our exploit (e.g., puts@GOT with shellcode address).
 *
 * ============================================================================
 *
 * ALTERNATIVE STRATEGY: Overwrite puts@GOT with shellcode
 *
 * Since NX is disabled, we can put shellcode in the meat[] buffer
 * and overwrite puts@GOT with the shellcode address.
 *
 * When puts() is called (e.g., to print "Completed..."), it jumps
 * to our shellcode instead!
 *
 * Steps:
 *   1. Put shellcode in meat[] at index 0 (or any non-multiple-of-3 index)
 *   2. Find puts@GOT address
 *   3. Calculate index to reach puts@GOT from meat[]
 *   4. Write shellcode address to puts@GOT
 *   5. Trigger puts() by doing any command that calls puts()
 *
 * ============================================================================
 */
/*
 * OverRide Level03 - Reconstructed Source Code
 * This is the reconstructed C source code for the level03 binary
 * from the OverRide series (42 School CTF)
 *
 * Key concepts demonstrated:
 * - XOR cipher encryption/decryption
 * - Switch statement as a control flow gate
 * - srand/rand for pseudo-random numbers
 * - system() call for shell spawning
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/*
 * Function: decrypt
 * -----------------
 * Decrypts a hardcoded ciphertext using XOR with the provided key.
 * If the decrypted text matches "Congratulations!", spawns a shell.
 *
 * Parameters:
 *   key - The XOR key (only lowest 8 bits are used via (char) cast)
 *
 * How it works:
 *   1. Initializes a buffer with hardcoded ciphertext
 *   2. XORs each character with the key
 *   3. Compares result with "Congratulations!"
 *   4. If match -> system("/bin/sh")
 *   5. If no match -> prints "Invalid Password"
 */
void decrypt(int key)
{
    /*
     * Hardcoded ciphertext: "Q}|u`sfg~sf{}|a3"
     * This is the encrypted form of "Congratulations!" using XOR key 18
     *
     * To verify:
     *   'Q' (0x51) XOR 18 (0x12) = 'C' (0x43)
     *   '}' (0x7d) XOR 18 (0x12) = 'o' (0x6f)
     *   '|' (0x7c) XOR 18 (0x12) = 'n' (0x6e)
     *   ...and so on for all 16 characters
     */
    char enc[17] = "Q}|u`sfg~sf{}|a3";

    /* Null-terminate the string (already has 16 chars + implicit null) */
    enc[16] = '\0';

    /* Get the length of the ciphertext */
    size_t len = strlen(enc);
    size_t i;

    /*
     * XOR each character with the key
     * The (char) cast means only the lowest 8 bits of key are used
     * This is important because it means any key value modulo 256
     * would produce the same result (e.g., key=18, key=274, key=530...)
     */
    for (i = 0; i < len; i++)
        enc[i] ^= (char)key;

    /*
     * Check if decryption produced the expected plaintext
     * If yes -> spawn a shell (we win!)
     * If no  -> print error message
     */
    if (strcmp(enc, "Congratulations!") == 0)
        system("/bin/sh");  /* SPAWN SHELL - SUCCESS! */
    else
        puts("\nInvalid Password");
}

/*
 * Function: test
 * --------------
 * Acts as a gatekeeper for the decrypt function.
 * Only allows controlled decryption (with our key) if the result
 * is in the valid range [0, 21]. Otherwise, uses a random key.
 *
 * Parameters:
 *   a - Our input (the password we enter)
 *   b - Hardcoded constant: 322424845 (0x1337d00d)
 *
 * How it works:
 *   1. Calculates key = b - a (322424845 - our_input)
 *   2. Checks if key is in range [0, 21] using a switch statement
 *   3. If in range -> calls decrypt(key) with OUR controlled key
 *   4. If out of range -> calls decrypt(rand()) with RANDOM key (unpredictable!)
 *
 * The switch statement is essentially a range check:
 *   - Cases 0-21: valid, call decrypt(key)
 *   - default: invalid, call decrypt(rand())
 */
void test(int a, int b)
{
    /* Calculate the key from our input and the hardcoded constant */
    int key = b - a;

    /*
     * Switch statement acts as a gate:
     * Only keys 0-21 are considered "valid"
     * Any other key triggers the random path (impossible to predict)
     *
     * This is the CRITICAL security check we must bypass!
     * We need: 0 <= key <= 21
     * Which means: 0 <= (322424845 - input) <= 21
     * Therefore: 322424824 <= input <= 322424845
     */
    switch ((unsigned int)key) {
        /* All valid cases fall through to decrypt(key) */
        case 0:  case 1:  case 2:  case 3:
        case 4:  case 5:  case 6:  case 7:
        case 8:  case 9:  case 10: case 11:
        case 12: case 13: case 14: case 15:
        case 16: case 17: case 18: case 19:
        case 20: case 21:
            /* VALID PATH: decrypt with our controlled key */
            decrypt(key);
            break;

        /* Default case: key is outside valid range */
        default:
            /*
             * INVALID PATH: decrypt with random number
             * rand() is seeded with time(0) in main(), so it's unpredictable
             * This path is essentially a dead end for exploitation
             */
            decrypt(rand());
    }
}

/*
 * Function: main
 * -------------
 * Entry point of the program.
 *
 * Flow:
 *   1. Seed random number generator with current time
 *   2. Print banner
 *   3. Ask for password (decimal number)
 *   4. Call test(input, 322424845)
 *   5. test() decides whether to use our input or randomness
 *
 * The hardcoded constant 322424845 = 0x1337d00d
 * "1337" = leet-speak for "leet" (elite)
 * "d00d" = leet-speak for "dude"
 * This is a common easter egg in CTF challenges!
 */
int main(void)
{
    int num;  /* Variable to store user input */

    /*
     * Seed the random number generator with current time
     * This makes rand() unpredictable (different each second)
     * If we end up in the default case of test(), we cannot predict
     * what key will be used - making exploitation impossible
     */
    srand(time(0));

    /* Print program banner */
    puts("***********************************");
    puts("*\t\tlevel03\t\t**");
    puts("***********************************");

    /* Prompt for password */
    printf("Password:");

    /*
     * Read decimal integer from user
     * scanf("%d", &num) reads a signed decimal integer
     * This is NOT vulnerable to buffer overflow (unlike gets() or fgets with wrong size)
     */
    scanf("%d", &num);

    /*
     * Call test() with our input and the hardcoded constant
     * test() will calculate key = 322424845 - num
     * and decide whether to decrypt with our key or a random key
     */
    test(num, 322424845);

    return 0;
}

/*
 * ============================================================================
 * EXPLOITATION WALKTHROUGH
 * ============================================================================
 *
 * Goal: Find input 'num' such that test() calls decrypt(key) with the
 *       correct XOR key to produce "Congratulations!"
 *
 * Step 1: Determine the correct XOR key
 *   - Ciphertext: "Q}|u`sfg~sf{}|a3"
 *   - Target plaintext: "Congratulations!"
 *   - XOR first byte: 'Q' (0x51) XOR 'C' (0x43) = 0x12 = 18
 *   - Verify: '}' (0x7d) XOR 'o' (0x6f) = 0x12 = 18 ✓
 *   - Key = 18 for all bytes (single-byte XOR cipher)
 *
 * Step 2: Find input that produces key = 18
 *   - key = 322424845 - input
 *   - 18 = 322424845 - input
 *   - input = 322424845 - 18
 *   - input = 322424827
 *
 * Step 3: Verify key is in valid range [0, 21]
 *   - key = 18
 *   - 0 <= 18 <= 21 ✓
 *   - Switch takes decrypt(key) path, not decrypt(rand())
 *
 * Step 4: Execute exploit
 *   - Input: 322424827
 *   - test(322424827, 322424845) -> key = 18
 *   - decrypt(18) XORs ciphertext with 18
 *   - Result: "Congratulations!" -> system("/bin/sh")
 *   - SHELL ACQUIRED!
 *
 * ============================================================================
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Global buffer for username input — fgets reads into 0x0804a040 */
char username_buf[256];

/*
** Compares the first 7 bytes of username_buf against "dat_wil".
** Returns 0 if they match (like memcmp), non-zero otherwise.
** Uses repz cmpsb internally (equivalent to strncmp).
*/
int verify_user_name(void)
{
    puts("verifying username....\n");
    return strncmp(username_buf, "dat_wil", 7);
}

/*
** Compares the first 5 bytes of the given password buffer against "admin".
** Returns 0 if they match, non-zero otherwise.
** NOTE: the return value is never used correctly in main — see below.
*/
int verify_user_pass(char *password)
{
    return strncmp(password, "admin", 5);
}

int main(void)
{
    /*
    ** Password buffer: allocated on the stack at esp+0x1c.
    ** Stack frame is 0x60 (96) bytes total.
    ** fgets reads up to 100 bytes (0x64) into this buffer.
    ** VULNERABILITY: buffer is only ~20 bytes before saved EIP,
    ** but up to 100 bytes are read → stack buffer overflow.
    */
    char password[100];  /* approximate; actual offset to EIP is 80 bytes */
    int  result;

    puts("********* ADMIN LOGIN PROMPT *********");
    printf("Enter Username: ");

    /* Reads into global buffer — safe (256 bytes, reads 256 bytes) */
    fgets(username_buf, 256, stdin);

    result = verify_user_name();
    if (result != 0)
    {
        puts("nope, incorrect username...\n");
        return 1;
    }

    puts("Enter Password: ");

    /*
    ** VULNERABILITY IS HERE:
    ** fgets reads 100 bytes (0x64) into 'password',
    ** but the buffer is only ~20 bytes before the saved return address.
    ** Overflow overwrites EIP → arbitrary code execution.
    */
    fgets(password, 100, stdin);

    result = verify_user_pass(password);

    /*
    ** INTENTIONALLY BROKEN LOGIC:
    ** Both branches (result == 0 and result != 0) check the same condition.
    ** There is NO reachable code path that grants access legitimately.
    ** The second `if (result == 0)` can never be reached after the first.
    ** This forces the exploit path: overflow the password buffer.
    */
    if (result != 0)
    {
        puts("nope, incorrect password...\n");
        return 1;
    }
    if (result == 0)  /* dead code — result cannot be 0 here after the check above */
    {
        return 0;
    }

    /* Never reached */
    puts("nope, incorrect password...\n");
    return 1;
}
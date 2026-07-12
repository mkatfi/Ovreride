# OverRide — Level03 Complete Walkthrough

## What is this level about?

This level is a **cryptographic reverse-engineering challenge**. The program asks for a password (as a decimal number), then performs a series of operations:
1. Subtracts your input from a hardcoded constant (`322424845`)
2. Checks if the result is between `0` and `21`
3. If yes, uses that result as an XOR key to decrypt a hardcoded ciphertext
4. If the decrypted text equals `"Congratulations!"`, you get a shell

If your input produces a result outside the `0-21` range, the program calls `decrypt(rand())` with a random number — making success impossible.

**The trick:** Find the exact input that makes the subtraction result equal the correct XOR key.

---

## Methodology: Step-by-Step Discovery

### Step 0 — Check the binary's defenses

The very first thing a hacker does is check what protections the binary has. Think of it like checking if a building has cameras, guards, or alarms before you try to get in.

```bash
checksec ./level03
```

Output:
```
RELRO           STACK CANARY      NX            PIE
Partial RELRO   Canary found      NX enabled    No PIE
```

Here's what each one means in simple terms:

| Protection | Status | What it means |
|-----------|--------|---------------|
| Stack Canary | **FOUND** | There IS a guard that detects stack smashing |
| NX | **ENABLED** | The stack is NOT executable — we cannot run shellcode from it |
| PIE | **NONE** | Addresses are fixed — we know where things are |


---

### Step 1 — Run it and observe

```bash
./level03
```

```
***********************************
*               level03         **
***********************************
Password:
```

Observations:
- Only asks for a password (no username)
- Takes a decimal number as input (`scanf("%d", &num)`)
- No obvious buffer overflow prompt
- The program seems to do some calculation with the input

---

### Step 2 — Find all functions (map the territory)

```bash
gdb ./level03 -batch -ex "info functions"
```

Key functions:
```
0x080485f4  clear_stdin
0x08048617  get_unum
0x0804864f  prog_timeout
0x08048660  decrypt
0x08048747  test
0x0804885a  main
```

Six functions. A hacker reads every single one.

---

### Step 3 — Reverse engineer the main function

```bash
gdb ./level03 -batch -ex "disas main"
```

From the source code:
```c
int main(void)
{
    int num;

    srand(time(0));

    puts("***********************************");
    puts("*\t\tlevel03\t\t**");
    puts("***********************************");
    printf("Password:");
    scanf("%d", &num);

    test(num, 322424845);

    return 0;
}
```

The program:
1. Seeds random number generator with current time (`srand(time(0))`)
2. Prints a banner
3. Asks for a password (decimal number via `scanf`)
4. Calls `test(num, 322424845)` — passing our input and a hardcoded constant

**Note:** `322424845` in hexadecimal is `0x1337d00d` — a classic "leet speak" number programmers use as a hint.

---

### Step 4 — Reverse engineer the test function

```bash
gdb ./level03 -batch -ex "disas test"
```

From the source code:
```c
void test(int a, int b)
{
    int key = b - a;

    switch ((unsigned int)key) {
        case 0:  case 1:  case 2:  case 3:
        case 4:  case 5:  case 6:  case 7:
        case 8:  case 9:  case 10: case 11:
        case 12: case 13: case 14: case 15:
        case 16: case 17: case 18: case 19:
        case 20: case 21:
            decrypt(key);
            break;
        default:
            decrypt(rand());
    }
}
```

**This is the gatekeeper!** The `test` function:
1. Calculates `key = 322424845 - our_input`
2. Checks if `key` is between `0` and `21` (inclusive)
3. If YES → calls `decrypt(key)` with our controlled value
4. If NO → calls `decrypt(rand())` with a **random** value (impossible to predict!)

**The attack path is clear:** We need to find an input such that `322424845 - input` equals the correct XOR key, AND that result must be between `0` and `21`.

---

### Step 5 — Reverse engineer the decrypt function

```bash
gdb ./level03 -batch -ex "disas decrypt"
```

From the source code:
```c
void decrypt(int key)
{
    char enc[17] = "Q}|u`sfg~sf{}|a3";
    enc[16] = '\0';
    size_t len = strlen(enc);
    size_t i;

    for (i = 0; i < len; i++)
        enc[i] ^= (char)key;

    if (strcmp(enc, "Congratulations!") == 0)
        system("/bin/sh");
    else
        puts("\nInvalid Password");
}
```


**This is the heart of the challenge!**

The `decrypt` function:
1. Initializes a buffer `enc` with the hardcoded ciphertext: `"Q}|u`sfg~sf{}|a3"`
2. XORs every character in `enc` with the `key` parameter (cast to `char`, so only the lowest 8 bits matter)
3. Compares the result with `"Congratulations!"`
4. If they match → opens a shell with `system("/bin/sh")`!
5. If not → prints "Invalid Password"

---

### Step 6 — Understand the XOR Cipher

XOR (Exclusive OR) is a bitwise operation with a special property: **it is its own inverse!**

```
Plaintext XOR Key = Ciphertext
Ciphertext XOR Key = Plaintext
Plaintext XOR Ciphertext = Key
```

This means if we know the ciphertext AND the plaintext, we can calculate the key.

### The ciphertext:
```
"Q}|u`sfg~sf{}|a3"
```

### The expected plaintext:
```
"Congratulations!"
```

### The XOR operation:
XOR compares two bits and returns `1` if they are different, `0` if they are the same:

```
  0 XOR 0 = 0
  0 XOR 1 = 1
  1 XOR 0 = 1
  1 XOR 1 = 0
```

---

### Step 7 — Calculate the XOR Key

We need to find what key, when XORed with the ciphertext, produces `"Congratulations!"`.

Let's do the math for the first byte:

```
Ciphertext byte 0: 'Q' = 0x51 = 81 (decimal)
Plaintext byte 0:  'C' = 0x43 = 67 (decimal)

Key = 81 XOR 67 = 18 (decimal) = 0x12

Binary:
  81 = 1010001
  18 = 0010010
  67 = 1000011
```

Let's verify with the second byte:
```
Ciphertext byte 1: '}' = 0x7d = 125 (decimal)
Plaintext byte 1:  'o' = 0x6f = 111 (decimal)

Key = 125 XOR 111 = 18 (decimal)
```

And the third:
```
Ciphertext byte 2: '|' = 0x7c = 124 (decimal)
Plaintext byte 2:  'n' = 0x6e = 110 (decimal)

Key = 124 XOR 110 = 18 (decimal)
```

**The key is 18 (0x12) for ALL bytes!** This is a single-byte XOR cipher.

You can verify this with a simple Python script:
```python
cipher = "Q}|u`sfg~sf{}|a3"
plain = "Congratulations!"
key = ord(cipher[0]) ^ ord(plain[0])  # key = 18
print("Key:", key)
for i in range(len(cipher)):
    assert (ord(cipher[i]) ^ key) == ord(plain[i])
print("Verified!")
```

---

### Step 8 — Calculate the Required Input

Now we know:
- The `decrypt` function needs `key = 18` to produce `"Congratulations!"`
- The `test` function calculates: `key = 322424845 - input`
- The `test` function only calls `decrypt(key)` if `key` is between `0` and `21`
- Since `18` is in range `[0, 21]`, we can reach the `decrypt(key)` path!

Solving for the input:
```
key = 322424845 - input
18  = 322424845 - input
input = 322424845 - 18
input = 322424827
```

**The password is `322424827`!**

When we input `322424827`:
1. `test(322424827, 322424845)` is called
2. `key = 322424845 - 322424827 = 18`
3. `key = 18` is in range `[0, 21]`, so `decrypt(18)` is called
4. `decrypt` XORs each character of `"Q}|u`sfg~sf{}|a3"` with `18`
5. Result: `"Congratulations!"` — MATCH!
6. `system("/bin/sh")` is called → we get a shell!

---

## How I Deduced This Path

### Why did I choose this route?

1. **Checked defenses first:** When I saw `Canary found` and `NX enabled`, I immediately knew traditional buffer overflow attacks (like in Level01) would NOT work. The stack is protected and non-executable. This forced me to look for a different vulnerability class.

2. **Ran the program:** It only asks for a decimal number via `scanf`. No string input, no `fgets`, no obvious overflow target. This ruled out buffer overflow entirely.

3. **Listed functions:** Found `main`, `test`, and `decrypt`. The `decrypt` function name is a huge hint — this is a crypto challenge, not a memory corruption challenge!

4. **Reverse engineered `test`:** The switch statement on `(unsigned int)key` with cases `0-21` is a clear gate. The `default` branch calls `decrypt(rand())` which is a dead end (random = unpredictable). The only viable path is through cases `0-21`.

5. **Reverse engineered `decrypt`:** Saw hardcoded ciphertext `"Q}|u`sfg~sf{}|a3"` and XOR operations against the key. The comparison with `"Congratulations!"` tells us exactly what plaintext we need to produce.

6. **Applied XOR properties:** Since XOR is reversible, and we know both the ciphertext and the desired plaintext, we calculated the key: `Key = 'Q' XOR 'C' = 18`.

7. **Traced the key back to input:** The key must come from `322424845 - input`. So `input = 322424845 - 18 = 322424827`.

8. **Verified the range:** `key = 18` falls within the `0-21` range, so the switch statement takes the `decrypt(key)` path instead of the `decrypt(rand())` dead end.

---

## The Exploit

### Method: XOR Cipher Reverse Engineering

No shellcode. No buffer overflow. No format string. Just pure math and reverse engineering!

### Step-by-step calculation:

```
Step 1: Identify the target plaintext
        Plaintext = "Congratulations!"

Step 2: Extract ciphertext from the binary
        Ciphertext = "Q}|u`sfg~sf{}|a3"

Step 3: Calculate the XOR key using the first byte
        Key = Ciphertext[0] XOR Plaintext[0]
        Key = 'Q' XOR 'C'
        Key = 0x51 XOR 0x43
        Key = 0x12 = 18 (decimal)

Step 4: Verify the key works for all bytes
        For each i: Ciphertext[i] XOR 18 == Plaintext[i]  ✓

Step 5: Calculate the required input
        key = 322424845 - input
        18  = 322424845 - input
        input = 322424845 - 18
        input = 322424827

Step 6: Verify the key is in the valid range [0, 21]
        18 is in [0, 21]  ✓
        → decrypt(18) will be called (not decrypt(rand()))
```

### The command:

```bash
echo "322424827" | ./level03
```

Or interactively:
```bash
./level03
# Then type: 322424827
```

### Result:
```
***********************************
*               level03         **
***********************************
Password:322424827
$ whoami
level04
$ cat /home/users/level04/.pass
kgv3tkEb9h2mLkRsPkXRfc2mHbjMxQzvb2FrgKkf
```

---

## Full Concept Map

```
Binary has stack canary → buffer overflow is blocked
      +
NX enabled → cannot execute shellcode on stack
      +
Program uses XOR cipher with hardcoded ciphertext
      +
Switch statement gates access: only keys 0-21 are valid
      +
XOR is reversible: Key = Plaintext XOR Ciphertext
      +
Key = 18, which is in valid range [0, 21]
      +
Input = 322424845 - 18 = 322424827
      =
Shell as level04
```

---

## Key Concepts Explained Simply

### XOR Cipher
XOR (Exclusive OR) is a bitwise operation. Think of it as a light switch: flipping it twice returns to the original state. This means:
- `Plaintext XOR Key = Ciphertext`
- `Ciphertext XOR Key = Plaintext`
- `Plaintext XOR Ciphertext = Key`

Because of this property, if you know any two of the three values, you can always calculate the third.

### Single-Byte XOR
When the same key byte is used to encrypt every byte of the plaintext, it's called a single-byte (or single-character) XOR cipher. In this level, the key `18` is applied to every character of the ciphertext. This is the simplest form of XOR encryption and is easily broken if you know or can guess any part of the plaintext.

### Stack Canary
A secret value placed on the stack before the return address. If a buffer overflow tries to overwrite the return address, it must also overwrite the canary. The program checks the canary before returning — if it changed, the program aborts. It's like a tamper-evident seal on a package. In this level, the presence of a canary tells us: "Don't try buffer overflow."

### NX (No-eXecute)
A CPU feature that marks certain memory regions (like the stack) as non-executable. Even if you inject shellcode into the stack, the CPU refuses to run it. It is like trying to run a program from a read-only document. In this level, NX being enabled tells us: "Don't try to execute code from the stack."

### Switch Statement as a Gate
The `test` function uses a switch statement to validate the key before calling `decrypt`. If the key is outside the `0-21` range, it calls `decrypt(rand())` — a random number that we cannot predict. This is a deliberate design to prevent brute-forcing: only inputs that produce a key in the valid range will be processed correctly.

### Why `322424845`?
This number is `0x1337d00d` in hexadecimal. "1337" is leet-speak for "leet" (elite), and "d00d" is leet-speak for "dude". Programmers often use these "easter egg" numbers in CTF challenges as hints that the number is important.

---

## Checklist

- [ ] Check defenses (checksec) — notice canary + NX!
- [ ] Run the program and observe behavior
- [ ] List functions (info functions)
- [ ] Reverse engineer every function
- [ ] Identify the cryptographic operation (XOR cipher)
- [ ] Extract ciphertext from binary (strings, x/s in GDB, or read source)
- [ ] Determine expected plaintext ("Congratulations!")
- [ ] Calculate XOR key: Key = Plaintext XOR Ciphertext
- [ ] Verify key is consistent across all bytes
- [ ] Trace key back to required input: input = 322424845 - key
- [ ] Verify the key is in the valid switch range [0, 21]
- [ ] Test the exploit
- [ ] Get the flag!

---

## Get the Flag

When the correct password is entered:

```bash
./level03
***********************************
*               level03         **
***********************************
Password:322424827
$ whoami
level04
$ cat /home/users/level04/.pass
kgv3tkEb9h2mLkRsPkXRfc2mHbjMxQzvb2FrgKkf
```

Then:
```bash
su level04
# paste the password: kgv3tkEb9h2mLkRsPkXRfc2mHbjMxQzvb2FrgKkf
```

---

## Source

Level from the OverRide series (42 School CTF)

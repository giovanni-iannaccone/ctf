from pwn import *

{{ binaries }}
context.binary = {{ elf_var }}

CMD = ""

gdbscript = """
decompiler connect
ida-types sync
"""

# args.REMOTE = True
args.DEBUG = True

ELF.binsh = lambda self: next(self.search(b"/bin/sh\x00"))
ifb = lambda x: int.from_bytes(x, "little")
sb = lambda x: str(x).encode()

ru  = lambda *x, **y: {{ remote }}.recvuntil(*x, **y)
rl  = lambda *x, **y: {{ remote }}.recvline(*x, **y)
rc  = lambda *x, **y: {{ remote }}.recv(*x, **y)
rcn = lambda *x, **y: {{ remote }}.recvn(*x, **y)
sla = lambda *x, **y: {{ remote }}.sendlineafter(*x, **y)
sa  = lambda *x, **y: {{ remote }}.sendafter(*x, **y)
sl  = lambda *x, **y: {{ remote }}.sendline(*x, **y)
sn  = lambda *x, **y: {{ remote }}.send(*x, **y)

def conn():
    global {{ remote }}
    if args.REMOTE:
        {{ remote }} = remote(CMD.split()[-2], int(CMD.split()[-1]), ssl=("--ssl" in CMD))
    elif args.DEBUG:
        {{ remote }} = gdb.debug({{ elf_var }}.path, gdbscript, aslr=False)
    else:
        {{ remote }} = process({{ elf_var }}.path)

def main():
    conn()

    # good luck pwning :D
    
    {{ remote }}.interactive()
    {{ remote }}.close()
    
if __name__ == "__main__":
    main()

# 实验 2A：栈溢出与 ROP 利用 — 源码

- 姓名：周广森
- 学号：202628016029027
- 仓库：https://github.com/MegalovaniA1/ex2a-lab-report

## 实验内容

按课件要求，课堂案例完成 4 道：

| 题目 | 关键技术 | 结果 |
| --- | --- | --- |
| ret2text | 覆盖返回地址跳到程序自带 `system("/bin/sh")` | getshell |
| ret2shellcode | 向 `.bss` 写入 shellcode 并跳转执行 | getshell |
| ret2syscall | 纯 ROP 布置 `execve`（`int 0x80`） | getshell |
| ret2libc3 | 泄露 `puts` 地址算 libc 基址，二次溢出 | getshell |

报告题：CTF-Wiki 中级 ROP 的 ret2csu（HITCON 2015 level5，x86-64），
用 `__libc_csu_init` 的通用 gadget 调用 `write` 泄露 libc，再二次溢出调用 `system`。

## 目录结构

```text
周广森_202628016029027_ex2A_src/
├── README.md
├── requirements.txt
├── GitHub链接.txt
├── exp/                    # 5 个利用脚本
│   ├── ret2text.py
│   ├── ret2shellcode.py
│   ├── ret2syscall.py
│   ├── ret2libc3.py
│   └── level5_ret2csu.py
├── challenge_src/          # 题目附带 C 源码（来自 CTF-Wiki ctf-challenges）
│   ├── ret2text.c
│   ├── ret2shellcode.c
│   ├── ret2syscall_rop.c
│   ├── ret2libc3.c
│   └── level5.c
└── logs/                   # 环境、checksec、偏移验证、gdb 调试与运行日志
```

## 环境

- WSL2 Ubuntu 22.04.4 LTS，内核 6.18.58.1-microsoft-standard-WSL2
- gcc 11.4.0，gdb 12.1，python 3.10.12
- pwntools 4.15.1，ROPgadget 7.7
- glibc 2.35（i386 与 x86-64）

```bash
sudo dpkg --add-architecture i386 && sudo apt update
sudo apt install -y gcc-multilib gdb libc6:i386 libc6-dev-i386 lib32z1 python3-pip
python3 -m pip install -r requirements.txt
```

## 复现步骤

1. 下载题目（或使用课程提供的二进制）：

   ```bash
   git clone --depth 1 https://github.com/ctf-wiki/ctf-challenges.git
   ```

   题目位于 `pwn/linux/user-mode/stackoverflow/` 下的
   `ret2text/bamboofox-ret2text`、`ret2shellcode/ret2shellcode-example`、
   `ret2syscall/bamboofox-ret2syscall`、`ret2libc/ret2libc3`、
   `ret2__libc_csu_init/hitcon-level5`。

2. 关闭 ASLR（每次重启 WSL 会话后需重设）：

   ```bash
   echo 0 | sudo tee /proc/sys/kernel/randomize_va_space
   ```

3. 按本机题目位置修改各脚本顶部的 `CHALL` 变量，然后运行：

   ```bash
   python3 exp/ret2text.py
   python3 exp/ret2shellcode.py
   python3 exp/ret2syscall.py
   python3 exp/ret2libc3.py
   python3 exp/level5_ret2csu.py
   ```

## 环境差异说明

- **ret2shellcode**：原题依赖老内核的 `READ_IMPLIES_EXEC` 让 `.bss` 可执行。本机内核 6.18 不再提供该行为，
  直接跳 `buf2` 会 NX 段错误。脚本会在题目目录生成副本 `ret2shellcode_rwx`，
  把数据段 `LOAD` 的 `p_flags` 由 RW 改为 RWE 以复现原始条件，原文件不变。
- **ret2libc3**：题目自带 libc 为 2.23，本地运行环境为 2.35，旧 libc 无法被新 ld.so 加载，
  因此脚本使用本机 `/lib/i386-linux-gnu/libc.so.6` 的偏移；两种 libc 的偏移对照见 `logs/`。
- **ret2libc3 第二轮**：经 `puts` 返回 `main` 后，`buf` 到返回地址的偏移由 112 变为 104，
  且 `system` 入口需要 16 字节栈对齐，脚本中已处理。

# Example prompt: ask a coding agent to list the cryptography in a codebase (lecture 10.5)

This is an example to copy and adapt. It works with any coding agent that can read your repository. Run it on a
branch or a copy, and do not let the agent change files for this task.

---

List every place where this repository uses cryptography: code, configuration files, scripts, and the
libraries that do the work. Include hashing, random secrets, TLS and SSH settings, certificates and keys.

Rules:
1. One row per use, in a Markdown table with these columns:
   | file:line | algorithm and key size | purpose | evidence |
2. "evidence" is the exact code or configuration text on that line, copied character for character.
3. Only list what you have read in the file. If you are not sure, write "unsure" in the purpose column.
   Do not guess line numbers.
4. After the table, list (a) configuration files and scripts that set cryptographic algorithms, and
   (b) dependencies that contain their own cryptographic library, with versions if you can see them.
5. Do not change any file.

---

Then check every row: `make lab-10.5` reads the table from `labs/s10/agent/answer.md` and checks each
file, line and evidence string against the code and against the Semgrep scan (`make lab-10.2`).

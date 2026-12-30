# Security

VariantHunter runs untrusted code, so its safety rules are part of the design. See section 2 of [ARCHITECTURE.md](ARCHITECTURE.md).

## Limits to know about

- Containers share a kernel with their VM. They reduce risk but are not perfect isolation. Use a VM that does not share your home folder.
- "Proven" means the sandbox saw the file access. It does not show that an attacker controls the input. A person decides that.
- The tool never contacts maintainers and never publishes findings.

## Reporting a problem in VariantHunter

Use GitHub private vulnerability reporting on this repository. Do not include unpublished findings about other projects.

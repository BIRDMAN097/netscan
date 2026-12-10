# NETSCAN

A readable wrapper around `nmap` — structured output instead of a wall of text.

## What it does

Runs `nmap` with XML output (`-oX -`), parses it with `xml.etree.ElementTree`, and displays the results as a clean, readable report.

## Modes

| Mode | nmap flags | Shows |
|---|---|---|
| `normal` | `-sn` | live hosts, RTT, RTT variance |
| `ports` | `-sT` | open ports + service names |
| `service` | `-sV` | ports + product + version fingerprints |

## Requirements

- `nmap` (`sudo apt install nmap`)
- Python 3
- `pyfiglet` + `colorama` (`pip install pyfiglet colorama`)

## Run

```bash
python3 netscan.py


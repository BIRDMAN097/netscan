#!/usr/bin/env python3

import subprocess
import xml.etree.ElementTree as ET
import pyfiglet
from colorama import Fore, Style, init
init(autoreset=True)
def safe_input(prompt):
    try:
         return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
              print()
              raise SystemExit(0)
       
def get_child(el,tag,attr,default=None):
    """safe .find().get() - returns default if child or attr is missing"""
    child = el.find(tag)
    return child.get(attr) if child is not None else default

def safe_ms(times, attr):
    """Parse Nmap's microsecond times into millisecond, or None"""
    if times is None:
       return None
    val = times.get(attr)
    if val is None:
       return None
    try:
         return int(val) / 1000
    except (ValueError, TypeError):
              return None

def fmt_ms(v):
    """ format a millisecond value or 'N/A' if None"""
    return f"{v:.2f}ms" if v is not None else "N/A"

def scan(target):
    command = ["nmap","-sn","-oX","-",target]

    try:
         result = subprocess.run(command, stdout=subprocess.PIPE,text=True,check=True, timeout=120, stderr=subprocess.DEVNULL,)
    except FileNotFoundError:
             print("NMAP NOT INSTALLED OR NOT IN PATH")
             return
    except subprocess.CalledProcessError as error:
             print("NMAP FAILED:")
             print(error.stderr)
             return
    
    try:
         root = ET.fromstring(result.stdout)

    except ET.ParseError as error:
             print(f"XML PARSING ERROR : {error}")
             return

    devices = []
    for host in root.findall("host"):
        address = host.find("address")
        times = host.find("times")
        status = host.find("status")

        if address is not None:
           devices.append({
             "ip": address.get("addr"),
             "srtt": safe_ms(times,"srtt"),
             "rttvar": safe_ms(times,"rttvar"),
           "state": status.get("state") if status is not None else None
            })
    
    for device in devices:
        print("IP: ", device["ip"])
        print("STATE: ", device["state"])
        print(f"SRTT: {fmt_ms(device['srtt'])}")
        print(f"RTTVAR:  {fmt_ms(device['rttvar'])}")
        print("-" *40)



def ports(target):

    command = ["nmap","-sT","-oX","-", target]
    try:
         result = subprocess.run(command, stdout=subprocess.PIPE,text=True,check=True, timeout=120, stderr=subprocess.DEVNULL,)
         
    except FileNotFoundError:
             print("NMAP NOT INSTALLED OR NOT IN PATH")
             return
    except subprocess.CalledProcessError as error:
             print("NMAP FAILED :")
             print(error.stderr)
             return
    try:
         root = ET.fromstring(result.stdout)

    except ET.ParseError as error:
             print(f"XML PARSING ERROR : {error}")
             return
    devices = []

    for host in root.findall("host"):
        address = host.find("address")
        times = host.find("times")
        status = host.find("status")
        ports = host.findall("ports/port")
        if address is not None:
            devices.append({
                "ip": address.get("addr"),
                "srtt": safe_ms(times,"srtt"),
                "rttvar": safe_ms(times,"rttvar"),
                "host_status": status.get("state") if status is not None else None,
                 "ports":[
                          {
                               "port": port.get("portid"),
                               "state": get_child(port, "state", "state"),
                               "service": get_child(port, "service", "name"),
                              }
                              for port in ports      
                         ]

             })
    for device in devices:
        print("IP: ", device["ip"])
        print("STATUS: ", device["host_status"])
        print(f"SRTT:  {fmt_ms(device['srtt'])}" )
        print(f"RTTVAR:  {fmt_ms(device['rttvar'])}")
        print("PORTS: ")
        print("-"*40)
        for port in device["ports"]:
            print("   PORT: ",port["port"])
            print("   STATE: ", port["state"])
            print("   SERVICE: ", port["service"])
            print(" " + "-" * 20)


def service(target):

    command = ["nmap","-sV","-oX","-", target]
    try:
         result = subprocess.run(command, stdout=subprocess.PIPE,text=True,check=True, stderr=subprocess.DEVNULL,)

    except FileNotFoundError:
             print("NMAP NOT INSTALLED OR NOT IN PATH")
             return
    except subprocess.CalledProcessError as error:
             print("NMAP FAILED :")
             print(error.stderr)
             return
    try:
         root = ET.fromstring(result.stdout)

    except ET.ParseError as error:
             print(f"XML PARSING ERROR : {error}")
             return
    devices = []

    for host in root.findall("host"):
        address = host.find("address")
        times = host.find("times")
        status = host.find("status")
        ports = host.findall("ports/port")
        if address is not None:
            devices.append({
                "ip": address.get("addr"),
                "srtt": safe_ms(times,"srtt"),
                "rttvar": safe_ms(times, "rttvar"),
                "host_status": status.get("state") if status is not None else None,
                 "ports":[
                       {
                          "port": port.get("portid"),
                          "state": get_child(port, "state", "state"),
                          "service": get_child(port, "service","name"),
                          "product": get_child(port, "service", "product"),
                           "version":get_child(port, "service","version")

                       }  
                   for port in ports       
                   ]
               })
    for device in devices:
        print("IP: ", device["ip"])
        print("STATUS: ", device["host_status"])
        print(f"SRTT:  {fmt_ms(device['srtt'])}" )
        print(f"RTTVAR:  {fmt_ms(device['rttvar'])}")
        print("PORTS: ")
        print("-"*40)
        for port in device["ports"]:
            print("   PORT: ",port["port"])
            print("   STATE: ", port["state"])
            print("   SERVICE: ", port["service"])
            print("   PRODUCT: ", port["product"])
            print("   VERSION: ", port["version"])
            print(" " + "-" * 20)



def banner():
    title = pyfiglet.figlet_format("NETSCAN", font="slant")

    print(Fore.CYAN + Style.BRIGHT)
    
   
    print(title.rstrip())
    print("\n       NETWORK INFORMATION & SCANNING TOOL             ")
    print("       Version 1.0                                     ")

    print(Fore.GREEN + " [ SYSTEM ] " + Style.RESET_ALL + "NETSCAN initialized")
    print(Fore.GREEN + " [ STATUS ] " + Style.RESET_ALL + "Ready")
    print()



if __name__ == "__main__":
      
      banner()



      target = safe_input("ENTER A TARGET : ").strip()
      mode = safe_input("CHOOSE A MODE : ").strip()

      if mode == "normal":
             print("\nSCANNING......\n")
             scan(target)
      elif mode == "ports":
               print("\n SCANNING......\n")
               ports(target)
      elif mode == "service":
               print("\n SCANNING......\n")
               service(target) 
      else:
         print("ENTER A VALID INPUT\n")










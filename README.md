# teensy
Exploit experimentation with Teensy 3.1

The following teensy sketch is designed to automate several tasks including:
      - admin acct creation (windows only, requires admin privs)
      - limited AV bypass via folder-level scanning exceptions (windows only, requires admin privs)
      - remote file download and upload (windows and mac)
      - privilege escalation (mac only, limited to pre-Mavericks)
      - remote shell accces (windows and mac)
      - remote RDP access (windows only)
  
In it's current state it's more a demo of what can be done with Teensy with much room for expansion and improvement (both functionality and coding) 
      
It's been tested on Mac (Maverick and earlier), Windows XP and Windows 7 and on Teensy 3.1.  

Some of the functions utilize slighlty modified versions of scripts found on the webz as well as Offsec's Peensy code: https://github.com/offensive-security/hid-backdoor-peensy

You are free to copy, modify, and reuse any or all of this code as long as you  maintain original author attribution and do not incorporate it into any commercial product or service. Be sure to only execute this sketch on targets for which you have expressed permission!

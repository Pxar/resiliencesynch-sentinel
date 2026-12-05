Sentinel 2.0.4 fixed apply script - ASCII only.
Copy this whole folder over C:\dev\resiliencesynch-sentinel, then run .\apply-2.0.4.ps1
The previous apply-2.0.4.ps1 had an em-dash that broke PowerShell 5.1 parsing. This version has no non-ASCII characters.

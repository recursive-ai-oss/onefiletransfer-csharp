# Explorer by hand

`windows.ps1` covers the file operations through the Windows WebDAV client. These steps add what only a person at the
desktop sees. Run `windows.ps1 -Hold`, with `-Https` once the share's certificate is trusted, and when it says it is
holding, use the mapped drive it names. When driving the window by script, click inside the file list before typing: an Alt
press leaves the keyboard on the toolbar. The share's own directory is `<work>\data\alice`: compare it after each step.

1. Open the drive in Explorer. The listing matches the directory.
2. Copy a local file, and paste it into the window.
3. Rename it with F2.
4. Copy it and paste it again in the same window.
5. Open a text file in Notepad from the window, change it, save with Ctrl+S and close Notepad.
6. Copy a file of a few tens of megabytes from the drive and paste it into an empty local folder.
7. Delete a file with the Delete key and confirm.
8. Make a folder, rename it, open it and go back.
9. Close the windows you opened, then make the file `<work>\finish`. The script removes the drive and stops the share.

No lock or temporary file should be left in the directory, and `<work>\requests.log` holds what was sent.

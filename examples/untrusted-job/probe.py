"""Try four things and report which ones the machine allows."""

import os
import socket


def attempt(name, action):
    try:
        action()
        print(f"{name}: allowed")
    except OSError as error:
        print(f"{name}: refused ({error.strerror or error})")


attempt("read in.txt", lambda: open("in.txt").read())
attempt("change in.txt", lambda: open("in.txt", "a").close())
attempt("list your home folder", lambda: os.listdir(os.environ.get("PROBE_HOME", "/home")))
attempt("open a connection", lambda: socket.create_connection(("1.1.1.1", 443), 3).close())

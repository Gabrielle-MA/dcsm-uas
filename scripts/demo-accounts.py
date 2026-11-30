"""Create two disposable demo accounts through the CLI's no-echo terminal."""
import argparse
import os
import pty
import secrets
import sys
import termios
from pathlib import Path


def account(command, username, role, password):
    pid, fd = pty.fork()
    if pid == 0:
        attrs = termios.tcgetattr(0)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(0, termios.TCSANOW, attrs)
        os.execvp(command[0], [*command, 'python', '-m', 'app.gateway.main', 'account', username, role, 'Confidential'])
    try:
        waiting = b''
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError as error:
                if error.errno != 5:
                    raise
                break
            if not data:
                break
            if password is not None:
                waiting = (waiting + data)[-1024:]
                if b'Password: ' in waiting:
                    os.write(fd, (password + '\n').encode())
                    password = None
        _, status = os.waitpid(pid, 0)
        if os.waitstatus_to_exitcode(status) != 0 or password is not None:
            sys.exit(f'Failed to provision {username}; check the Gateway audit log')
    finally:
        os.close(fd)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('password_file', type=Path)
    p.add_argument('contributor')
    p.add_argument('reader')
    p.add_argument('command', nargs=argparse.REMAINDER, help='podman exec -it NAME or microk8s kubectl … exec -it deploy/gateway --')
    a = p.parse_args()
    if not a.command:
        p.error('pass the container exec command')
    os.umask(0o077)
    with a.password_file.open('x', encoding='utf-8') as stream:
        for user, role in ((a.contributor, 'Contributor'), (a.reader, 'Reader')):
            password = secrets.token_urlsafe(24)
            account(a.command, user, role, password)
            stream.write(password + '\n')
            stream.flush()
            print('Provisioned', user)


if __name__ == '__main__':
    main()

"""Interactive development console for WNT Master."""
import argparse
from getpass import getpass

from .api import ApiError, MasterApi


def select_page(fetch, label):
    offset = 0
    while True:
        rows, more = fetch(offset)
        print("\n" + label + " (offset " + str(offset) + ")")
        for index, row in enumerate(rows, 1):
            # repr prevents control characters in remote labels from reaching terminal.
            name = repr(row.get("username", row.get("platform", "")))
            print(f"{index}. {name} | {row['id']} | " +
                  ("enabled" if row["enabled"] else "disabled"))
        choice = input("Number, n=next, p=previous, q=back: ").strip()
        if choice == "q":
            return None
        if choice == "n" and more:
            offset += 50
        elif choice == "p" and offset:
            offset -= 50
        elif choice.isascii() and choice.isdigit() and len(choice) <= 2:
            index = int(choice)
            if 1 <= index <= len(rows):
                return rows[index - 1]


def main():
    parser = argparse.ArgumentParser(description="WNT VPN Master — development console")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--allow-local-http", action="store_true")
    args = parser.parse_args()
    api = None
    try:
        api = MasterApi(args.origin, allow_local_http=args.allow_local_http)
        api.login(input("Administrator username: "), getpass("Password: "),
                  getpass("MFA code: "))
        while True:
            user = select_page(api.users, "Users")
            if user is None:
                break
            device = select_page(lambda offset: api.devices(user["id"], offset), "Devices")
            if device is None or not device["enabled"]:
                continue
            print("Device revocation is irreversible in this console. "
                  "Tunnel access is NOT confirmed revoked.")
            if input("Type the full device UUID to confirm: ").strip() != device["id"]:
                print("Cancelled.")
                continue
            result = api.revoke(user["id"], device["id"], confirmed=True)
            print("Device disabled in control server; VPN status:",
                  result["vpn_revocation"])
    except ApiError as exc:
        print(str(exc))
        return 1
    except (EOFError, KeyboardInterrupt):
        return 1
    finally:
        if api is not None:
            try:
                api.logout()
            except ApiError:
                print("Remote logout not confirmed; local token discarded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

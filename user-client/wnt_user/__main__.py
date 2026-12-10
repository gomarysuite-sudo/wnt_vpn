"""Development console for authorized catalog and device inventory."""
import argparse
import getpass

from .api import ApiError, UserApi


def main():
    parser = argparse.ArgumentParser(description="WNT VPN User development console")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--allow-local-http", action="store_true")
    args = parser.parse_args()
    try:
        api = UserApi(args.origin, allow_local_http=args.allow_local_http)
        api.login(input("Username: "), getpass.getpass("Password: "))
        try:
            print("Authorized catalog only; VPN connection is not implemented.")
            offset = 0
            while True:
                rows, more = api.servers(offset)
                for row in rows:
                    print(row["id"], row["name"], row["region"], row["protocol"])
                if not more or input("Next page? [y/N] ").lower() != "y":
                    break
                offset += 50
            if input("Enroll this Windows device? Type ENROLL: ") == "ENROLL":
                row = api.register_device("windows", confirmed=True)
                print("Device enrolled:", row["id"], "(not a VPN credential)")
        finally:
            api.logout()
    except (ApiError, EOFError, KeyboardInterrupt) as exc:
        print(str(exc) if isinstance(exc, ApiError) else "Cancelled.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

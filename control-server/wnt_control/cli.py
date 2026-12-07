import argparse
import getpass

from sqlalchemy import delete

from .db import AuthSession, Database, RateBucket, Report, bootstrap_admin, now

def main():
    parser = argparse.ArgumentParser(description="WNT development control server maintenance")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db")
    admin = sub.add_parser("bootstrap-admin")
    admin.add_argument("username")
    sub.add_parser("purge-expired")
    args = parser.parse_args()
    db = Database()
    if args.command == "init-db":
        db.initialize()
        print("Development schema initialized")
    elif args.command == "bootstrap-admin":
        password = getpass.getpass("Administrator password: ")
        if password != getpass.getpass("Repeat password: "):
            parser.error("Passwords do not match")
        try:
            bootstrap_admin(db, args.username, password)
        except ValueError as e:
            parser.error(str(e))
        print("Administrator created")
    elif args.command == "purge-expired":
        with db.session.begin() as s:
            s.execute(delete(AuthSession).where(AuthSession.expires_at <= now()))
            s.execute(delete(Report).where(Report.created_at < now() - 30 * 86400))
            s.execute(delete(RateBucket).where(RateBucket.expires_at <= now()))
        print("Expired sessions and reports purged")

if __name__ == "__main__":
    main()

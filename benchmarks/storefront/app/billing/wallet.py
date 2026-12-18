"""Wallet balance operations. Amounts are integer cents."""
from app.common import db


def balance(user_id):
    row = db.fetch_one("SELECT balance FROM wallets WHERE user_id = ?", (user_id,))
    return row["balance"] if row else 0


def credit(user_id, amount):
    with db.transaction() as connection:
        connection.execute("UPDATE wallets SET balance = balance + ? WHERE user_id = ?", (amount, user_id))


def debit(user_id, amount):
    """Take AMOUNT from the wallet if it is covered."""
    current = balance(user_id)
    if current < amount:
        raise ValueError("insufficient funds")
    db.execute("UPDATE wallets SET balance = ? WHERE user_id = ?", (current - amount, user_id))


def transfer(sender, recipient, amount):
    with db.transaction() as connection:
        row = connection.execute("SELECT balance FROM wallets WHERE user_id = ?", (sender,)).fetchone()
        if row is None or row["balance"] < amount:
            raise ValueError("insufficient funds")
        connection.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, sender))
        connection.execute("UPDATE wallets SET balance = balance + ? WHERE user_id = ?", (amount, recipient))

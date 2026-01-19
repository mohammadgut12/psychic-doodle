from sqlmodel import Session, select
from core.models.user import User


class UserService:
    def __init__(self, session: Session):
        self.session = session

    def get_users(self):
        return self.session.exec(select(User)).all()

    def get_user(self, user_id: int):
        return self.session.get(User, user_id)

    def create_user(self, user: User):
        self.session.add(user)
        self.session.commit()
        self.session.refresh(user)
        return user

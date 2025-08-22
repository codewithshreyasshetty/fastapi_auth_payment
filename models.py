from pydantic import BaseModel, EmailStr
from typing import Optional

class User(BaseModel):
    email: EmailStr
    hashed_password: str
    full_name: Optional[str] = None
    is_active: bool = True

class UserInDB(User):
    id: str

class Payment(BaseModel):
    order_id: str
    user_id: str
    amount: float
    status: str

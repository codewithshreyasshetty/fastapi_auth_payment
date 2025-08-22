from fastapi import APIRouter, Depends, HTTPException
from app_settings import settings
from jose import JWTError, jwt
from motor.motor_asyncio import AsyncIOMotorClient
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/signin")
router = APIRouter()

client = AsyncIOMotorClient(settings.MONGODB_URL)
db = client["fastapi_auth_pay"]
users_collection = db["users"]

SECRET_KEY = settings.SECRET_KEY
ALGORITHM = "HS256"

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=401,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    user = await users_collection.find_one({"email": email})
    if user is None:
        raise credentials_exception
    return user

@router.get("/profile")
async def read_profile(current_user: dict = Depends(get_current_user)):
    return {"email": current_user["email"], "full_name": current_user.get("full_name")}

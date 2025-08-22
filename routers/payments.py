from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from motor.motor_asyncio import AsyncIOMotorClient
from app_settings import settings
import razorpay
from routers.profile import get_current_user

router = APIRouter()

client = AsyncIOMotorClient(settings.MONGODB_URL)
db = client["fastapi_auth_pay"]
payments_collection = db["payments"]

razorpay_client = razorpay.Client(auth=(settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET))

class PaymentRequest(BaseModel):
    amount: float

@router.post("/create-payment")
async def create_payment(payment: PaymentRequest, current_user: dict = Depends(get_current_user)):
    order = razorpay_client.order.create({
        "amount": int(payment.amount * 100),
        "currency": "INR",
        "payment_capture": 1
    })
    payment_record = {
        "order_id": order["id"],
        "user_id": str(current_user["_id"]),
        "amount": payment.amount,
        "status": "created"
    }
    await payments_collection.insert_one(payment_record)
    return {"order_id": order["id"], "amount": payment.amount}

class PaymentVerifyRequest(BaseModel):
    order_id: str
    payment_id: str
    signature: str

@router.post("/verify-payment")
async def verify_payment(data: PaymentVerifyRequest, current_user: dict = Depends(get_current_user)):
    try:
        razorpay_client.utility.verify_payment_signature({
            "razorpay_order_id": data.order_id,
            "razorpay_payment_id": data.payment_id,
            "razorpay_signature": data.signature
        })
    except Exception:
        raise HTTPException(status_code=400, detail="Payment verification failed")
    await payments_collection.update_one({"order_id": data.order_id}, {"$set": {"status": "paid"}})
    return {"msg": "Payment verified and marked as paid"}

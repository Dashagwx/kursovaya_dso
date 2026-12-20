"""Input validation and output serialization (marshmallow).

Every input schema derives from StrictSchema: unknown fields are rejected
(protection against mass assignment, A4) and NUL characters are refused
(PostgreSQL cannot store them; found by fuzzing).
"""
from marshmallow import RAISE, Schema, ValidationError, fields, pre_load, validate

MAX_UNIT_PRICE = 1_000_000
MAX_QUANTITY = 100


def _has_nul(value) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_has_nul(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_nul(v) for v in value)
    return False


class StrictSchema(Schema):
    class Meta:
        unknown = RAISE

    @pre_load
    def _reject_nul(self, data, **_kwargs):
        if _has_nul(data):
            raise ValidationError("NUL characters are not allowed")
        return data


class RegisterSchema(StrictSchema):
    email = fields.Email(required=True, validate=validate.Length(max=255))
    password = fields.String(required=True, validate=validate.Length(min=8, max=128))
    full_name = fields.String(load_default="", validate=validate.Length(max=255))
    phone = fields.String(load_default=None, allow_none=True, validate=validate.Length(max=32))


class LoginSchema(StrictSchema):
    email = fields.Email(required=True, validate=validate.Length(max=255))
    password = fields.String(required=True, validate=validate.Length(max=128))


class UserOutSchema(Schema):
    id = fields.Integer()
    email = fields.Email()
    full_name = fields.String()
    phone = fields.String(allow_none=True)
    role = fields.String()
    is_active = fields.Boolean()
    created_at = fields.DateTime()


class UserUpdateSchema(StrictSchema):
    """The only fields a user may change in their own profile (A4)."""

    full_name = fields.String(validate=validate.Length(max=255))
    phone = fields.String(allow_none=True, validate=validate.Length(max=32))


class OrderItemSchema(StrictSchema):
    sku = fields.String(required=True, validate=validate.Length(min=1, max=64))
    name = fields.String(required=True, validate=validate.Length(min=1, max=255))
    quantity = fields.Integer(required=True, validate=validate.Range(min=1, max=MAX_QUANTITY))
    unit_price = fields.Decimal(required=True, places=2, as_string=True,
                                validate=validate.Range(min=0, max=MAX_UNIT_PRICE))


class OrderCreateSchema(StrictSchema):
    shipping_address = fields.String(required=True, validate=validate.Length(min=5, max=512))
    comment = fields.String(load_default=None, allow_none=True, validate=validate.Length(max=1024))
    # A5: only https; the target host is checked again before every request.
    callback_url = fields.Url(load_default=None, allow_none=True, schemes={"https"},
                              require_tld=True, validate=validate.Length(max=1024))
    items = fields.List(fields.Nested(OrderItemSchema), required=True,
                        validate=validate.Length(min=1, max=50))


class OrderUpdateSchema(StrictSchema):
    shipping_address = fields.String(validate=validate.Length(min=5, max=512))
    comment = fields.String(allow_none=True, validate=validate.Length(max=1024))


class OrderStatusSchema(StrictSchema):
    status = fields.String(required=True,
                           validate=validate.OneOf(["shipped", "cancelled", "paid"]))


class OrderSearchSchema(StrictSchema):
    status = fields.String(load_default="", validate=validate.Length(max=32))
    q = fields.String(load_default="", validate=validate.Length(max=100))


class PaymentOutSchema(Schema):
    id = fields.Integer()
    provider_payment_id = fields.String(allow_none=True)
    amount = fields.Decimal(as_string=True)
    status = fields.String()
    created_at = fields.DateTime()


class OrderItemOutSchema(Schema):
    sku = fields.String()
    name = fields.String()
    quantity = fields.Integer()
    unit_price = fields.Decimal(as_string=True)


class OrderOutSchema(Schema):
    id = fields.Integer()
    user_id = fields.Integer()
    status = fields.String()
    shipping_address = fields.String()
    comment = fields.String(allow_none=True)
    callback_url = fields.String(allow_none=True)
    total = fields.Decimal(as_string=True)
    created_at = fields.DateTime()
    updated_at = fields.DateTime()
    items = fields.List(fields.Nested(OrderItemOutSchema))
    payments = fields.List(fields.Nested(PaymentOutSchema))


class PaginationSchema(StrictSchema):
    # A6 fixed: both values are bounded (page caused a bigint overflow -> 500).
    page = fields.Integer(load_default=1, validate=validate.Range(min=1, max=10_000))
    per_page = fields.Integer(load_default=20, validate=validate.Range(min=1, max=100))


class WebhookSchema(StrictSchema):
    payment_id = fields.String(required=True, validate=validate.Length(max=128))
    order_id = fields.Integer(required=True, validate=validate.Range(min=1, max=2_147_483_647))
    status = fields.String(required=True,
                           validate=validate.OneOf(["succeeded", "failed", "refunded"]))
    amount = fields.Decimal(required=True, as_string=True,
                            validate=validate.Range(min=0, max=10_000_000_000))

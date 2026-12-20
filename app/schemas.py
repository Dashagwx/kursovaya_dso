"""Input validation and output serialization (marshmallow)."""
from marshmallow import Schema, ValidationError, fields, validate, validates


class RegisterSchema(Schema):
    email = fields.Email(required=True)
    password = fields.String(required=True, validate=validate.Length(min=8, max=128))
    full_name = fields.String(load_default="", validate=validate.Length(max=255))
    phone = fields.String(load_default=None, validate=validate.Length(max=32))


class LoginSchema(Schema):
    email = fields.Email(required=True)
    password = fields.String(required=True)


class UserOutSchema(Schema):
    id = fields.Integer()
    email = fields.Email()
    full_name = fields.String()
    phone = fields.String(allow_none=True)
    role = fields.String()
    is_active = fields.Boolean()
    created_at = fields.DateTime()


class UserUpdateSchema(Schema):
    """Fields a user is allowed to change in their own profile."""

    full_name = fields.String(validate=validate.Length(max=255))
    phone = fields.String(allow_none=True, validate=validate.Length(max=32))


class OrderItemSchema(Schema):
    sku = fields.String(required=True, validate=validate.Length(min=1, max=64))
    name = fields.String(required=True, validate=validate.Length(min=1, max=255))
    quantity = fields.Integer(required=True, validate=validate.Range(min=1, max=1000))
    unit_price = fields.Decimal(required=True, places=2, as_string=True,
                                validate=validate.Range(min=0))


class OrderCreateSchema(Schema):
    shipping_address = fields.String(required=True, validate=validate.Length(min=5, max=512))
    comment = fields.String(load_default=None, validate=validate.Length(max=1024))
    callback_url = fields.Url(load_default=None, schemes={"http", "https"})
    items = fields.List(fields.Nested(OrderItemSchema), required=True,
                        validate=validate.Length(min=1, max=50))


class OrderUpdateSchema(Schema):
    shipping_address = fields.String(validate=validate.Length(min=5, max=512))
    comment = fields.String(allow_none=True, validate=validate.Length(max=1024))


class OrderStatusSchema(Schema):
    status = fields.String(required=True,
                           validate=validate.OneOf(["shipped", "cancelled", "paid"]))


class PaymentOutSchema(Schema):
    id = fields.Integer()
    provider_payment_id = fields.String(allow_none=True)
    amount = fields.Decimal(as_string=True)
    status = fields.String()
    created_at = fields.DateTime()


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
    items = fields.List(fields.Nested(OrderItemSchema))
    payments = fields.List(fields.Nested(PaymentOutSchema))


class PaginationSchema(Schema):
    page = fields.Integer(load_default=1, validate=validate.Range(min=1))
    per_page = fields.Integer(load_default=20)

    @validates("per_page")
    def _per_page(self, value):
        if value < 1:
            raise ValidationError("per_page must be positive")


class WebhookSchema(Schema):
    payment_id = fields.String(required=True)
    order_id = fields.Integer(required=True)
    status = fields.String(required=True,
                           validate=validate.OneOf(["succeeded", "failed", "refunded"]))
    amount = fields.Decimal(required=True, as_string=True)

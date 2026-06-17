from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("myapp", "0002_remove_batch_end_date_remove_batch_name_and_more"),
    ]

    operations = [
        migrations.CreateModel(
            name="PasswordResetOTP",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("email", models.EmailField(db_index=True, max_length=254)),
                (
                    "account_type",
                    models.CharField(
                        choices=[("user", "User"), ("student", "Student")],
                        default="user",
                        max_length=20,
                    ),
                ),
                ("otp_code", models.CharField(max_length=6)),
                ("expires_at", models.DateTimeField()),
                ("used", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
        ),
        migrations.AddIndex(
            model_name="passwordresetotp",
            index=models.Index(fields=["email", "account_type", "used"], name="myapp_passw_email_c23537_idx"),
        ),
    ]

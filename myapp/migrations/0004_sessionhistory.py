from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ("myapp", "0003_passwordresetotp"),
    ]

    operations = [
        migrations.CreateModel(
            name="SessionHistory",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("role", models.CharField(default="", max_length=20)),
                ("user_ref_id", models.CharField(blank=True, default="", max_length=64)),
                ("full_name", models.CharField(blank=True, default="", max_length=150)),
                ("email", models.EmailField(blank=True, default="", max_length=254)),
                ("center_name", models.CharField(blank=True, default="", max_length=200)),
                ("login_time", models.DateTimeField(auto_now_add=True)),
                ("logout_time", models.DateTimeField(blank=True, null=True)),
                ("spent_minutes", models.PositiveIntegerField(default=0)),
                (
                    "user",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
        ),
        migrations.AddIndex(
            model_name="sessionhistory",
            index=models.Index(fields=["role", "login_time"], name="myapp_sessi_role_76ece9_idx"),
        ),
        migrations.AddIndex(
            model_name="sessionhistory",
            index=models.Index(fields=["email", "login_time"], name="myapp_sessi_email_597d4d_idx"),
        ),
    ]

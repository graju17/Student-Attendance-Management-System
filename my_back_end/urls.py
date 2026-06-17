"""
URL configuration for my_back_end project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.0/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView
from myapp import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.get_data, name='get_data'),
    path('users/login', views.users_login, name='users_login'),
    path('users/token/refresh', TokenRefreshView.as_view(), name='token_refresh'),
    path('users/me', views.users_me, name='users_me'),
    path('history', views.session_history_collection, name='session_history_collection'),
    path('history/session/start', views.session_history_start, name='session_history_start'),
    path('history/session/end', views.session_history_end, name='session_history_end'),
    path('auditlogs', views.auditlogs_collection, name='auditlogs_collection'),
    path('users/forgot-password/request', views.forgot_password_request, name='forgot_password_request'),
    path('users/forgot-password/verify', views.forgot_password_verify, name='forgot_password_verify'),
    path('users/forgot-password/reset', views.forgot_password_reset, name='forgot_password_reset'),
    path('users', views.users_collection, name='users_collection'),
    path('users/<int:item_id>', views.users_item, name='users_item'),
    path('holidays', views.holidays_collection, name='holidays_collection'),
    path('centers', views.centers_collection, name='centers_collection'),
    path('centers/<int:item_id>', views.centers_item, name='centers_item'),
    path('batches', views.batches_collection, name='batches_collection'),
    path('batches/<int:item_id>', views.batches_item, name='batches_item'),
    path('api/students', views.students_collection, name='students_collection'),
    path('api/save-student', views.students_collection, name='save_student'),
    path('api/students/<int:item_id>', views.students_item, name='students_item'),
]

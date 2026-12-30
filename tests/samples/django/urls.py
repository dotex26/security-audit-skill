from django.urls import path
urlpatterns = [path('users/<int:id>/', views.user)]

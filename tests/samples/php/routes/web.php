<?php
Route::get('/admin/users', [UserController::class, 'index']);
Route::post('/orders', [OrderController::class, 'store'])->middleware('auth');

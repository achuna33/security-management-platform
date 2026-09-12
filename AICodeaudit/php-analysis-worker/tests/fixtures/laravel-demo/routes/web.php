<?php

use App\Http\Controllers\AuditController;
use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

Route::get('/users/{id}', [UserController::class, 'show']);
Route::get('/audit/{id}', [AuditController::class, 'index']);

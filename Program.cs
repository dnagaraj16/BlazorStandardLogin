using BlazorStandardLogin.Components;
using BlazorStandardLogin.Models;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity.Data;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

//// Add services to the container.
//builder.Services.AddRazorComponents()
//    .AddInteractiveServerComponents();

builder.Services.AddRazorPages();

builder.Services.AddAntiforgery(o =>
{
    o.HeaderName = "X-CSRF-TOKEN";
});


builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Blazorlogin"; // Set the login path to the Blazor component
        options.Cookie.HttpOnly = true; // Mitigate XSS attacks by making the cookie inaccessible to client-side scripts
        options.Cookie.SameSite = SameSiteMode.Lax; // Mitigate CSRF attacks by restricting cookie sending to same-site requests
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // Ensure the cookie is only sent over HTTPS
        options.Cookie.Name = ".BlazorServerApp.Aut"; // Set a custom cookie name for better identification
        options.SlidingExpiration = true; // Enable sliding expiration to extend the session on activity
        options.ExpireTimeSpan = TimeSpan.FromMinutes(15); // Set a reasonable expiration time for the authentication cookie
    });

builder.Services.AddAuthorization();
builder.Services.AddCascadingAuthenticationState();

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();


var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

app.UseHttpsRedirection();

app.UseStaticFiles();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.UseAntiforgery();
app.MapRazorPages();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.MapGet("/auth/antiforgery", (HttpContext ctx, IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(ctx);
    return Results.Ok(new { token = tokens.RequestToken });
})
.AllowAnonymous();


//app.MapPost("/auth/login", async (
//    LoginRequest input,
//    IAuthenticationService auth,
//    HttpContext ctx) =>


app.MapPost("/auth/login", async (
    HttpContext ctx,
    IAntiforgery antiforgery,
    SecureLoginInputModel input) =>
{
    // Validate Anti-forgery (token header + cookie)
    await antiforgery.ValidateRequestAsync(ctx);

    // TODO: replace with DB/SP validation
    // ## create a service to validate credentials from DB 

    if (input.UserName == "admin" && input.Password == "password")
    {
        var claims = new[] { new Claim(ClaimTypes.Name, input.UserName) };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        await ctx.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            principal,
            new AuthenticationProperties
            {
                IsPersistent = false,
                ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(15)
            });

        return Results.Ok();
    }

    return Results.Unauthorized();
})
.AllowAnonymous();


app.MapPost("/auth/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok();
});


app.MapPost("/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Redirect("/Blazorlogin");
});

app.Run();

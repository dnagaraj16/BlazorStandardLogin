using System.ComponentModel.DataAnnotations;

namespace BlazorStandardLogin.Models
{
    public class SecureLoginInputModel
    {

        [Required]
        public string UserName { get; set; } = string.Empty;

        [Required]
        public string Password { get; set; } = string.Empty;

    }
}

use Test2::V0;
use Test2::Require::Module 'Test2::Tools::FastCheck';

use Test2::Tools::FastCheck;
use HTTP::SecureHeaders;

# refs https://w3c.github.io/webappsec-csp/#framework-directive-source-list
my $source = fc->oneof(
    fc->constant_from(qw(* 'self' 'none' 'unsafe-inline' 'strict-dynamic' https: data:)),
    fc->domain,
    fc->domain->map(sub { "https://*.$_[0]:443" }),
    fc->base64_string(min_length => 4)->map(sub { "'nonce-$_[0]'" }),
);

my $name = fc->constant_from(
    qw(default-src script-src style-src img-src connect-src frame-ancestors form-action)
);

my $directive = fc->tuple($name, fc->array($source, min_length => 1, max_length => 4))
    ->map(sub { my ($name, $sources) = @{$_[0]}; join ' ', $name, @$sources });

my $policy = fc->array($directive, min_length => 1, max_length => 4)
    ->map(sub { join '; ', @{$_[0]} });

my $invalid_character = fc->string(unit => 'binary', min_length => 1, max_length => 1)
    ->filter(sub { $_[0] =~ /[^\t\x20-\x2B\x2D-\x7E]/ });

sub is_accepted { HTTP::SecureHeaders::check_content_security_policy($_[0]) }

property 'accepts any list of sources' => [ $policy ], sub {
    my ($policy) = @_;
    ok is_accepted($policy);
};

property 'refuses invalid characters, wherever they are' => [ $policy, $invalid_character, fc->nat ], sub {
    my ($policy, $character, $offset) = @_;
    substr($policy, $offset % (1 + length $policy), 0) = $character;
    ok !is_accepted($policy);
};

property 'refuses invalid names' => [ $directive, fc->constant_from(split //, q{!"#$%&'()*+./:<=>?@[]^_`{|}~}) ], sub {
    my ($directive, $character) = @_;
    ok !is_accepted("$character$directive");
};

done_testing;

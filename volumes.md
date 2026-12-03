package ec2 // import "github.com/aws/aws-sdk-go-v2/service/ec2"

type DescribeVolumesOutput struct {

	// The token to include in another request to get the next page of items. This
	// value is null when there are no more items to return.
	NextToken *string

	// Information about the volumes.
	Volumes []types.Volume

	// Metadata pertaining to the operation's result.
	ResultMetadata middleware.Metadata

	// Has unexported fields.
}

---
package types // import "github.com/aws/aws-sdk-go-v2/service/ec2/types"

type Volume struct {

	// This parameter is not returned by CreateVolume.
	//
	// Information about the volume attachments.
	Attachments []VolumeAttachment

	// The Availability Zone for the volume.
	AvailabilityZone *string

	// The ID of the Availability Zone for the volume.
	AvailabilityZoneId *string

	// The time stamp when volume creation was initiated.
	CreateTime *time.Time

	// Indicates whether the volume is encrypted.
	Encrypted *bool

	// This parameter is not returned by CreateVolume.
	//
	// Indicates whether the volume was created using fast snapshot restore.
	FastRestored *bool

	// The number of I/O operations per second (IOPS). For gp3 , gp3a , io1 , io2 , and
	// io2a volumes, this represents the number of IOPS that are provisioned for the
	// volume. For gp2 volumes, this represents the baseline performance of the volume
	// and the rate at which the volume accumulates I/O credits for bursting.
	Iops *int32

	// The Amazon Resource Name (ARN) of the KMS key that was used to protect the
	// volume encryption key for the volume.
	KmsKeyId *string

	// Indicates whether Amazon EBS Multi-Attach is enabled.
	MultiAttachEnabled *bool

	// The Multi-Availability Zone configuration of the volume. Returned only for
	// Multi-Availability Zone volumes.
	MultiAvailabilityZoneConfiguration *MultiAvailabilityZoneVolumeConfiguration

	// The service provider that manages the volume.
	Operator *OperatorResponse

	// The Amazon Resource Name (ARN) of the Outpost.
	OutpostArn *string

	// The ID of the Amazon Web Services account that owns the volume.
	OwnerId *string

	// The size of the volume, in GiBs.
	Size *int32

	// The snapshot from which the volume was created, if applicable.
	SnapshotId *string

	// The ID of the source volume from which the volume copy was created. Only for
	// volume copies.
	SourceVolumeId *string

	// This parameter is not returned by CreateVolume.
	//
	// Reserved for future use.
	SseType SSEType

	// The volume state.
	State VolumeState

	// Any tags assigned to the volume.
	Tags []Tag

	// The throughput that the volume supports, in MiB/s.
	Throughput *int32

	// Specifies whether the volume reports TRIM support to the operating system when
	// the volume is attached to an EC2 instance. Amazon EBS applies this intent only
	// when the volume attaches to an EC2 instance, and TRIM support on the volume
	// stays the same for the life of the attachment. To check whether an attached
	// volume is reporting TRIM support, use TrimState in the attachments of the
	// volume. Volumes created from a snapshot don't inherit the source volume's
	// setting. For more information, see [Amazon EBS TRIM]in the Amazon EBS User Guide.
	//
	// Valid values:
	//
	//   - enabled : The volume reports TRIM support to the operating system.
	//
	//   - disabled : The volume does not report TRIM support to the operating system.
	//
	// [Amazon EBS TRIM]: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-trim.html
	TrimOnAttach TrimOnAttach

	// The Amazon Resource Name (ARN) of the volume.
	VolumeArn *string

	// The ID of the volume.
	VolumeId *string

	// The Amazon EBS Provisioned Rate for Volume Initialization (volume
	// initialization rate) specified for the volume during creation, in MiB/s. If no
	// volume initialization rate was specified, the value is null .
	VolumeInitializationRate *int32

	// The volume type.
	VolumeType VolumeType

	// Has unexported fields.
}
    Describes a volume.
